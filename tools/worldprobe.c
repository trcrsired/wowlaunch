// worldprobe - LD_PRELOAD helper for the WoW world-auth handshake.
//
// It does NOT modify any game code (the anti-tamper runtime rejects that).
// Instead, when SMSG_AUTH_CHALLENGE (opcode 0x4e) is received it installs
// x86 hardware *data* breakpoints (perf_event_open, 4 slots) on the challenge
// payload for the receiving thread, then records every access: exact
// instruction pointer plus the general-purpose registers.  That reveals the
// code that consumes the server challenge (the proof computation) without
// patching .text.
//
// Build: gcc -shared -fPIC -O2 -o worldprobe.so worldprobe.c -ldl -lpthread
// Env:   WP_OUT=/dir   (default /tmp/wp)
//        WP_MAX=200   max samples to log
// After the run parse $WP_OUT/samples.log; IPs are in-process addresses and
// each line also has the image RVA if the IP falls in the WowCN image.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <pthread.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <asm/perf_regs.h>

#define MAXBP 4
static char g_out[400] = "/tmp/wp";
static int  g_logfd = -1;
static uint64_t g_base = 0, g_size = 0;
static volatile int g_set = 0;
static long g_max = 400;
static long g_count = 0;
static int  g_fd[MAXBP] = { -1, -1, -1, -1 };
static struct perf_event_mmap_page *g_meta[MAXBP];
static int  g_page = 0;
static __thread int busy = 0;

static ssize_t (*r_recv)(int, void *, size_t, int);
static ssize_t (*r_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t (*r_recvmsg)(int, struct msghdr *, int);
static ssize_t (*r_read)(int, void *, size_t);

// ---- output -------------------------------------------------------------
static void wraw(int fd, const void *p, size_t n)
{
    const char *c = p;
    while (n) { long w = syscall(SYS_write, fd, c, n); if (w <= 0) break; c += w; n -= (size_t)w; }
}
static void whex(int fd, uint64_t v)
{
    char b[18]; b[0] = '0'; b[1] = 'x';
    for (int i = 17; i >= 2; --i) { int d = (int)(v & 15); b[i] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; }
    wraw(fd, b, 18);
}
static void wdec(int fd, long v)
{
    char b[24]; int i = 23; b[i] = 0; unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
    if (!u) b[--i] = '0';
    while (u) { b[--i] = (char)('0' + (u % 10)); u /= 10; }
    if (v < 0) b[--i] = '-';
    wraw(fd, b + i, 23 - (size_t)i);
}

// ---- base discovery (image region) --------------------------------------
static void find_base(void)
{
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return;
    static char maps[1 << 20]; size_t n = 0;
    for (;;) { long r = syscall(SYS_read, fd, maps + n, sizeof maps - n - 1); if (r <= 0) break; n += (size_t)r; if (n + 1 >= sizeof maps) break; }
    syscall(SYS_close, fd); maps[n] = 0;
    char *line = maps;
    while (line && *line) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        unsigned long long a = 0, b = 0; char perms[8] = {0}; char path[256] = {0};
        int got = sscanf(line, "%llx-%llx %7s %*s %*s %*s %255[^\n]", &a, &b, perms, path);
        if (got >= 3 && perms[2] == 'x' && (b - a) >= 0x4000000ULL && (b - a) <= 0x8000000ULL &&
            strstr(path, "memfd")) { g_base = a; g_size = b - a; break; }
        if (!nl) break;
        line = nl + 1;
    }
}

static int is_challenge(const void *buf, size_t len)
{
    if (len < 20) return 0;
    const unsigned char *b = buf;
    uint32_t sz; memcpy(&sz, b, 4);
    uint16_t ty, op; memcpy(&ty, b + 16, 2); memcpy(&op, b + 18, 2);
    return sz == (uint32_t)(len - 16) && ty == 0 && op == 0x4e;
}

// ---- perf ring ----------------------------------------------------------
static void drain_one(int idx)
{
    struct perf_event_mmap_page *meta = g_meta[idx];
    if (!meta) return;
    char *data = (char *)meta + g_page;
    uint64_t rsz = meta->data_size;
    uint64_t head = meta->data_head;
    __sync_synchronize();
    uint64_t tail = meta->data_tail;
    while (tail < head && g_count < g_max) {
        struct perf_event_header *ph = (void *)(data + (tail % rsz));
        if (ph->size < sizeof(*ph)) break;
        if (ph->type == PERF_RECORD_SAMPLE) {
            unsigned char *p = (unsigned char *)(ph + 1);
            uint64_t ip; memcpy(&ip, p, 8); p += 8;
            uint32_t pid, tid; memcpy(&pid, p, 4); p += 4; memcpy(&tid, p, 4); p += 4;
            uint64_t abi, nr; memcpy(&abi, p, 8); p += 8; memcpy(&nr, p, 8); p += 8;
            ++g_count;
            wraw(g_logfd, "S ip=", 5); whex(g_logfd, ip);
            if (g_base && ip >= g_base && ip < g_base + g_size) {
                wraw(g_logfd, " rva=", 5); whex(g_logfd, ip - g_base);
            }
            wraw(g_logfd, " bp=", 4); wdec(g_logfd, idx);
            wraw(g_logfd, " tid=", 5); wdec(g_logfd, tid);
            wraw(g_logfd, " nr=", 4); wdec(g_logfd, (long)nr);
            for (uint64_t i = 0; i < nr && i < 32 && (size_t)(p - (unsigned char *)(ph + 1)) + 8 <= ph->size; ++i) {
                uint64_t v; memcpy(&v, p, 8); p += 8;
                wraw(g_logfd, " ", 1); whex(g_logfd, v);
            }
            wraw(g_logfd, "\n", 1);
        }
        tail += ph->size;
    }
    meta->data_tail = tail;
}

static void *drain_worker(void *arg)
{
    (void)arg;
    for (int iter = 0; iter < 3000 && g_count < g_max; ++iter) {
        for (int i = 0; i < MAXBP; ++i) if (g_meta[i]) drain_one(i);
        usleep(2000);
    }
    return NULL;
}

static int open_bp(uint64_t addr)
{
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof pe);
    pe.type = PERF_TYPE_BREAKPOINT;
    pe.size = sizeof pe;
    pe.bp_type = HW_BREAKPOINT_RW;
    pe.bp_addr = addr;
    pe.bp_len = HW_BREAKPOINT_LEN_8;
    pe.sample_period = 1;
    pe.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_REGS_INTR;
    uint64_t mask = 0;
    mask |= 1ULL << PERF_REG_X86_AX; mask |= 1ULL << PERF_REG_X86_BX;
    mask |= 1ULL << PERF_REG_X86_CX; mask |= 1ULL << PERF_REG_X86_DX;
    mask |= 1ULL << PERF_REG_X86_SI; mask |= 1ULL << PERF_REG_X86_DI;
    mask |= 1ULL << PERF_REG_X86_BP; mask |= 1ULL << PERF_REG_X86_SP;
    mask |= 1ULL << PERF_REG_X86_IP; mask |= 1ULL << PERF_REG_X86_FLAGS;
    for (int r = PERF_REG_X86_R8; r <= PERF_REG_X86_R15; ++r) mask |= 1ULL << r;
    pe.sample_regs_intr = mask;
    pe.exclude_kernel = 1; pe.exclude_hv = 1;
    int fd = (int)syscall(SYS_perf_event_open, &pe, 0, -1, -1, 0);
    if (fd < 0 && g_logfd >= 0) {
        wraw(g_logfd, "E addr=", 7); whex(g_logfd, addr);
        wraw(g_logfd, " errno=", 7); wdec(g_logfd, errno);
        wraw(g_logfd, "\n", 1);
    }
    return fd;
}

static void arm(const void *buf)
{
    if (g_set) return;
    g_set = 1;
    find_base();
    wraw(g_logfd, "C buf=", 6); whex(g_logfd, (uint64_t)(uintptr_t)buf);
    wraw(g_logfd, " base=", 6); whex(g_logfd, g_base);
    wraw(g_logfd, " size=", 6); whex(g_logfd, g_size);
    wraw(g_logfd, "\n", 1);
    // watch the challenge point (payload starts at +20; point at +37).  Use
    // 8-byte aligned slots covering +32..+64.
    uint64_t b = (uint64_t)(uintptr_t)buf;
    uint64_t addrs[2] = { b + 40, b + 48 };
    for (int i = 0; i < 2; ++i) {
        g_fd[i] = open_bp(addrs[i]);
        if (g_fd[i] >= 0) {
            g_meta[i] = mmap(NULL, (size_t)g_page * 9, PROT_READ | PROT_WRITE, MAP_SHARED, g_fd[i], 0);
            if (g_meta[i] == MAP_FAILED) g_meta[i] = NULL;
            ioctl(g_fd[i], PERF_EVENT_IOC_ENABLE, 0);
        }
        wraw(g_logfd, "B i=", 4); wdec(g_logfd, i);
        wraw(g_logfd, " addr=", 6); whex(g_logfd, addrs[i]);
        wraw(g_logfd, " fd=", 4); wdec(g_logfd, g_fd[i]);
        wraw(g_logfd, "\n", 1);
    }
    pthread_t t;
    if (pthread_create(&t, NULL, drain_worker, NULL) == 0) pthread_detach(t);
}

// ---- socket hooks -------------------------------------------------------
static void maybe_arm(const void *buf, size_t len)
{
    if (!g_set && buf && is_challenge(buf, len)) arm(buf);
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    ssize_t r = r_recv(fd, buf, len, flags);
    if (r > 0 && !busy) { busy = 1; maybe_arm(buf, (size_t)r); busy = 0; }
    return r;
}
ssize_t recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *a, socklen_t *al)
{
    ssize_t r = r_recvfrom(fd, buf, len, flags, a, al);
    if (r > 0 && !busy) { busy = 1; maybe_arm(buf, (size_t)r); busy = 0; }
    return r;
}
ssize_t recvmsg(int fd, struct msghdr *m, int flags)
{
    ssize_t r = r_recvmsg(fd, m, flags);
    if (r > 0 && !busy && m->msg_iovlen >= 1) { busy = 1; maybe_arm(m->msg_iov[0].iov_base, (size_t)r); busy = 0; }
    return r;
}
ssize_t read(int fd, void *buf, size_t len)
{
    ssize_t r = r_read(fd, buf, len);
    if (r > 0 && !busy) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode)) { busy = 1; maybe_arm(buf, (size_t)r); busy = 0; }
    }
    return r;
}

__attribute__((constructor))
static void init(void)
{
    const char *o = getenv("WP_OUT"); if (o && *o) snprintf(g_out, sizeof g_out, "%s", o);
    const char *m = getenv("WP_MAX"); if (m) g_max = atol(m);
    syscall(SYS_mkdirat, AT_FDCWD, g_out, 0755);
    char p[512]; snprintf(p, sizeof p, "%s/samples.log", g_out);
    g_logfd = (int)syscall(SYS_openat, AT_FDCWD, p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    g_page = (int)sysconf(_SC_PAGESIZE);
    r_recv = dlsym(RTLD_NEXT, "recv");
    r_recvfrom = dlsym(RTLD_NEXT, "recvfrom");
    r_recvmsg = dlsym(RTLD_NEXT, "recvmsg");
    r_read = dlsym(RTLD_NEXT, "read");

    if (getenv("WP_SELFTEST")) {
        int fd = open_bp((uint64_t)(uintptr_t)&g_count);
        if (fd >= 0) { wraw(g_logfd, "T ok fd=", 8); wdec(g_logfd, fd); wraw(g_logfd, "\n", 1); }
        char *f = (char *)malloc(256);
        if (f) { memset(f, 0x41, 256); arm(f); }
    }
}
