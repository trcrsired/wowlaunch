// hooklib - in-process PE-code function hooker for the WoW client under Wine.
//
// It patches the game's code with int3 at chosen RVAs (addresses are resolved
// through /proc/self/maps at runtime, so ASLR does not matter), installs a
// SIGTRAP handler that logs the Win64 argument registers, optionally dumps a
// memory region named by a register, then single-steps over the original
// instruction and re-arms the breakpoint.
//
// Hooks are installed when the client calls connect() to the world port (3724),
// i.e. after the protector has unpacked the image and before the world-auth
// crypto runs.
//
// Env:
//   HK_OUT=/dir                 output directory (hits.log + dump.bin)
//   HK_TRIGGER_PORT=3724        install hooks on connect() to this port
//   HK_INSTALL_NOW=1            install at startup instead of on connect
//   HK_LIST=<spec>;<spec>;...   hook specs
//     spec = RVA[:PTRREG[:PTROFF[:LENSPEC]]]
//       PTRREG  : c=rcx d=rdx 8=r8 9=r9 s=rsp
//       PTROFF  : signed hex offset added to PTRREG
//       LENSPEC : <number>         fixed byte count
//               | <reg>            length taken from a register
//               | <reg>*<scale>    register * scale
//   HK_CAP=8192                 max bytes dumped per hit
//   HK_MAXHITS=20000            stop dumping after this many hits
//
// Build:
//   gcc -shared -fPIC -O2 -o hooklib.so hooklib.c -ldl
//
// Record format in dump.bin (native little-endian):
//   u32 magic=0x4b4f4f48 ('HOOK'); u32 hook_idx; u64 seq; u64 len; u8 data[len]

#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <ucontext.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>

#include <pthread.h>

#define MAXHOOK 32
#define MAXLIST 4096

struct hook {
    uint64_t rva;
    uint64_t addr;      // resolved runtime address
    unsigned char orig; // original first byte
    int      ptr_reg;   // index into regl(), -1 = no memory dump
    long     ptr_off;
    int      len_reg;   // -1 = fixed
    long     len_scale; // multiply register length by this
    long     fixed_len;
    unsigned long hits;
    int      once;      // restore and stop after the first hit
    int      active;
    int      seen;
};

// Expected first bytes of each function, taken from the unpacked image dump
// (/tmp/opencode/wowcn_unpacked.bin).  A site is only patched when the live
// bytes match, so we never write int3 into a still-encrypted page.
static const struct { uint64_t rva; unsigned char b[4]; } g_expect[] = {
    { 0x1bd00d, { 0x48, 0x8b, 0xf9, 0x48 } }, // SHA-512 transform dispatcher
    { 0x1b3800, { 0x48, 0x89, 0x7c, 0x24 } }, // SHA-256 transform dispatcher
    { 0x1cdc60, { 0x48, 0x89, 0x7c, 0x24 } }, // KeccakF1600 (Win64)
    { 0x1cdbe0, { 0x53, 0x55, 0x41, 0x54 } }, // KeccakF1600 (C)
    { 0x43097d0, { 0x4d, 0x85, 0xc0, 0x0f } }, // SHA-512 variant
    { 0x430ac30, { 0x4d, 0x85, 0xc0, 0x0f } },
    { 0x441bdd0, { 0x48, 0x8b, 0xc1, 0x4c } }, // memcpy
};
static const unsigned char *expected_bytes(uint64_t rva)
{
    for (unsigned i = 0; i < sizeof g_expect / sizeof g_expect[0]; ++i)
        if (g_expect[i].rva == rva) return g_expect[i].b;
    return 0;
}

static struct hook g_h[MAXHOOK];
static int  g_nh = 0;
static uint64_t g_base = 0;
static int  g_installed = 0;
static int  g_logfd = -1, g_dumpfd = -1;
static int  g_cap = 8192;
static long g_maxhits = 20000;
static long g_totalhits = 0;
static uint64_t g_seq = 0;
static int  g_trigger_port = 3724;
static int  g_install_now = 0;
static volatile int g_in_handler = 0;

static __thread int      t_single = 0;
static __thread int      t_rearm = 1;
static __thread uint64_t t_addr = 0;

// ---- async-signal-safe output -------------------------------------------
static void wraw(int fd, const void *p, size_t n)
{
    const char *c = (const char *)p;
    while (n) {
        long w = syscall(SYS_write, fd, c, n);
        if (w <= 0) break;
        c += w; n -= (size_t)w;
    }
}
static void whex(int fd, uint64_t v)
{
    char b[18]; b[0] = '0'; b[1] = 'x';
    for (int i = 17; i >= 2; --i) { int d = (int)(v & 15); b[i] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; }
    wraw(fd, b, 18);
}
static void wdec(int fd, long v)
{
    char b[24]; int i = 23; b[i] = 0;
    unsigned long u = v < 0 ? (unsigned long)(-v) : (unsigned long)v;
    if (!u) b[--i] = '0';
    while (u) { b[--i] = (char)('0' + (u % 10)); u /= 10; }
    if (v < 0) b[--i] = '-';
    wraw(fd, b + i, 23 - (size_t)i);
}

static uint64_t regval(ucontext_t *uc, int idx)
{
    switch (idx) {
    case 0: return (uint64_t)uc->uc_mcontext.gregs[REG_RCX];
    case 1: return (uint64_t)uc->uc_mcontext.gregs[REG_RDX];
    case 2: return (uint64_t)uc->uc_mcontext.gregs[REG_R8];
    case 3: return (uint64_t)uc->uc_mcontext.gregs[REG_R9];
    case 4: return (uint64_t)uc->uc_mcontext.gregs[REG_RSP];
    }
    return 0;
}

static void log_hit(int h, ucontext_t *uc)
{
    struct hook *hk = &g_h[h];
    uint64_t seq = ++g_seq;
    hk->hits++;
    g_totalhits++;

    char line[256]; int p = 0;
    const char *tag = "H h=";
    memcpy(line + p, tag, 4); p += 4;
    { char t[12]; int q = 0; unsigned v = (unsigned)h; if (!v) t[q++] = '0'; char r[12]; int rn = 0;
      while (v) { r[rn++] = (char)('0' + v % 10); v /= 10; } while (rn) t[q++] = r[--rn]; memcpy(line + p, t, (size_t)q); p += q; }
    const char *r2 = " seq="; memcpy(line + p, r2, 5); p += 5;
    { char t[24]; int q = 0; unsigned long long v = seq; char r[24]; int rn = 0; if (!v) r[rn++] = '0';
      while (v) { r[rn++] = (char)('0' + v % 10); v /= 10; } while (rn) t[q++] = r[--rn]; memcpy(line + p, t, (size_t)q); p += q; }
    wraw(g_logfd, line, (size_t)p);

    static const char *names[5] = { " rcx=", " rdx=", " r8=", " r9=", " rsp=" };
    for (int i = 0; i < 5; ++i) { wraw(g_logfd, names[i], 5); whex(g_logfd, regval(uc, i)); }
    wraw(g_logfd, " rva=", 5); whex(g_logfd, hk->rva);
    wraw(g_logfd, " tid=", 5); wdec(g_logfd, (long)syscall(SYS_gettid));
    wraw(g_logfd, "\n", 1);

    if (hk->ptr_reg < 0 || g_totalhits > g_maxhits) return;

    uint64_t ptr = regval(uc, hk->ptr_reg) + (uint64_t)(int64_t)hk->ptr_off;
    long len;
    if (hk->len_reg >= 0) {
        len = (long)(regval(uc, hk->len_reg) * (uint64_t)hk->len_scale);
    } else {
        len = hk->fixed_len;
    }
    if (len <= 0) return;
    if (len > g_cap) len = g_cap;
    // Only dump plausible user addresses.
    if (ptr < 0x10000 || ptr > 0x7fffffffffffULL) return;

    uint32_t magic = 0x4b4f4f48u, hi = (uint32_t)h;
    uint64_t ln = (uint64_t)len;
    wraw(g_dumpfd, &magic, 4);
    wraw(g_dumpfd, &hi, 4);
    wraw(g_dumpfd, &seq, 8);
    wraw(g_dumpfd, &ln, 8);
    // copy in chunks, guarding against unreadable pages
    long off = 0;
    char buf[4096];
    while (off < len) {
        long want = len - off; if (want > (long)sizeof buf) want = (long)sizeof buf;
        // Use process_vm_readv on self for safe copy (returns partial on fault).
        struct iovec li, ri;
        li.iov_base = buf; li.iov_len = (size_t)want;
        ri.iov_base = (void *)(uintptr_t)(ptr + (uint64_t)off); ri.iov_len = (size_t)want;
        long got = syscall(SYS_process_vm_readv, (pid_t)syscall(SYS_getpid), &li, 1UL, &ri, 1UL, 0UL);
        if (got <= 0) break;
        wraw(g_dumpfd, buf, (size_t)got);
        if (got < want) break;
        off += got;
    }
}

static void on_trap(int sig, siginfo_t *si, void *uc_)
{
    (void)sig; (void)si;
    ucontext_t *uc = (ucontext_t *)uc_;
    uint64_t rip = (uint64_t)uc->uc_mcontext.gregs[REG_RIP];

    if (t_single) {
        // second trap: we executed the original instruction
        t_single = 0;
        if (t_addr && t_rearm) *(volatile unsigned char *)(uintptr_t)t_addr = 0xCC;
        uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
        return;
    }

    if (g_in_handler) return;
    g_in_handler = 1;

    uint64_t addr = rip - 1;
    int h = -1;
    for (int i = 0; i < g_nh; ++i) if (g_h[i].addr == addr) { h = i; break; }
    if (h < 0) {
        // Not one of ours: restore RIP and let default action proceed.
        g_in_handler = 0;
        return;
    }

    log_hit(h, uc);

    // single-step over the original instruction
    *(volatile unsigned char *)(uintptr_t)addr = g_h[h].orig;
    t_single = 1;
    t_rearm = g_h[h].once ? 0 : 1;
    t_addr = addr;
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)addr;
    uc->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;

    g_in_handler = 0;
}

// ---- installation --------------------------------------------------------
static void setup_sigtrap(void)
{
    static char alt[1 << 16];
    stack_t ss; ss.ss_sp = alt; ss.ss_size = sizeof alt; ss.ss_flags = 0;
    sigaltstack(&ss, NULL);
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_trap;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGTRAP, &sa, NULL);
}

static uint32_t safe_read32(uint64_t addr)
{
    uint32_t v = 0;
    struct iovec li, ri;
    li.iov_base = &v; li.iov_len = 4;
    ri.iov_base = (void *)(uintptr_t)addr; ri.iov_len = 4;
    long got = syscall(SYS_process_vm_readv, (pid_t)syscall(SYS_getpid), &li, 1UL, &ri, 1UL, 0UL);
    return got == 4 ? v : 0xFFFFFFFFu;
}

static int find_base(void)
{
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    static char maps[1 << 20]; size_t n = 0;
    for (;;) { long r = syscall(SYS_read, fd, maps + n, sizeof maps - n - 1); if (r <= 0) break; n += (size_t)r; if (n + 1 >= sizeof maps) break; }
    syscall(SYS_close, fd); maps[n] = 0;

    uint64_t pick = 0, fallback = 0;
    char *line = maps;
    while (line && *line) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        unsigned long long a = 0, b = 0; char perms[8] = {0}; char path[256] = {0};
        int got = sscanf(line, "%llx-%llx %7s %*s %*s %*s %255[^\n]", &a, &b, perms, path);
        if (got >= 3 && perms[0] == 'r' && (b - a) >= 0x1000000ULL && (b - a) <= 0x20000000ULL &&
            (strstr(path, "memfd") || strstr(path, "Wow") || strstr(path, ".dll") || strstr(path, ".exe"))) {
            uint32_t s = safe_read32(a + 0x1bd00d);
            static int rcnt = 0;
            if (g_logfd >= 0 && (rcnt++ % 20) == 0) {
                wraw(g_logfd, "R base=", 7); whex(g_logfd, a);
                wraw(g_logfd, " size=", 6); whex(g_logfd, b - a);
                wraw(g_logfd, " perm=", 6); wraw(g_logfd, perms, 4);
                wraw(g_logfd, " s=", 3); whex(g_logfd, s);
                wraw(g_logfd, " path=", 6); wraw(g_logfd, path, strlen(path));
                wraw(g_logfd, "\n", 1);
            }
            if (s == 0x48f98b48u && !pick && perms[2] == 'x') pick = a;   // 48 8b f9 48, executable
            if (!fallback && perms[1] == 'x' && perms[2] == 'x') fallback = a;
        }
        if (!nl) break;
        line = nl + 1;
    }
    if (pick) { g_base = pick; return 1; }
    return 0;
}

static int regidx(char c)
{
    switch (c) { case 'c': return 0; case 'd': return 1; case '8': return 2; case '9': return 3; case 's': return 4; }
    return -1;
}

static void *verify_worker(void *arg);

static int code_ready(void);

static void open_outputs(void)
{
    if (g_logfd >= 0) return;
    char path[512];
    snprintf(path, sizeof path, "%s/hits.log", getenv("HK_OUT") ? getenv("HK_OUT") : "/tmp");
    g_logfd = (int)syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    snprintf(path, sizeof path, "%s/dump.bin", getenv("HK_OUT") ? getenv("HK_OUT") : "/tmp");
    g_dumpfd = (int)syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_APPEND, 0644);
}

static int patch_sites(void)
{
    int total = 0, active = 0;
    for (int i = 0; i < g_nh; ++i) {
        struct hook *hk = &g_h[i];
        ++total;
        if (hk->active) { ++active; continue; }
        if (!hk->addr) hk->addr = g_base + hk->rva;
        unsigned char *p = (unsigned char *)(uintptr_t)hk->addr;
        unsigned char cur[4] = { p[0], p[1], p[2], p[3] };
        const unsigned char *e = expected_bytes(hk->rva);
        int match = e ? (cur[0] == e[0] && cur[1] == e[1] && cur[2] == e[2] && cur[3] == e[3]) : 1;
        if (!hk->seen) {
            hk->seen = 1;
            wraw(g_logfd, "B h=", 4); wdec(g_logfd, i);
            wraw(g_logfd, " rva=", 5); whex(g_logfd, hk->rva);
            wraw(g_logfd, " got=", 5);
            whex(g_logfd, ((uint64_t)cur[0] << 24) | ((uint64_t)cur[1] << 16) | ((uint64_t)cur[2] << 8) | cur[3]);
            wraw(g_logfd, " match=", 7); wdec(g_logfd, match);
            wraw(g_logfd, "\n", 1);
        }
        if (!match) continue;
        unsigned long page = (unsigned long)(hk->addr & ~0xfffULL);
        if (mprotect((void *)page, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) continue;
        hk->orig = *(unsigned char *)(uintptr_t)hk->addr;
        *(volatile unsigned char *)(uintptr_t)hk->addr = 0xCC;
        hk->active = 1; ++active;
    }
    return total == active;
}

static void install_hooks(void)
{
    if (g_installed) return;
    g_installed = 1;
    const char *b = getenv("HK_BASE");
    if (b) g_base = strtoull(b, NULL, 0);
    if (!g_base && !find_base()) return;
    open_outputs();
    setup_sigtrap();
}

static void *verify_worker(void *arg)
{
    (void)arg;
    sleep(1);
    for (int i = 0; i < g_nh; ++i) {
        if (!g_h[i].addr) continue;
        unsigned char b = *(volatile unsigned char *)(uintptr_t)g_h[i].addr;
        wraw(g_logfd, "V h=", 4); wdec(g_logfd, i);
        wraw(g_logfd, " rva=", 5); whex(g_logfd, g_h[i].rva);
        wraw(g_logfd, " byte=", 6); whex(g_logfd, b);
        wraw(g_logfd, " hit=", 5); wdec(g_logfd, (long)g_h[i].hits);
        wraw(g_logfd, " active=", 8); wdec(g_logfd, g_h[i].active);
        wraw(g_logfd, "\n", 1);
    }
    return NULL;
}

// ---- connect() hook to trigger installation ------------------------------
static int (*r_connect)(int, const struct sockaddr *, socklen_t);

int connect(int fd, const struct sockaddr *addr, socklen_t alen)
{
    if (!r_connect) r_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "connect");
    if (addr && !g_installed) {
        int port = -1;
        if (addr->sa_family == AF_INET && alen >= (socklen_t)sizeof(struct sockaddr_in))
            port = ntohs(((const struct sockaddr_in *)addr)->sin_port);
        else if (addr->sa_family == AF_INET6 && alen >= (socklen_t)sizeof(struct sockaddr_in6))
            port = ntohs(((const struct sockaddr_in6 *)addr)->sin6_port);
        if (port == g_trigger_port && code_ready()) install_hooks();
    }
    return r_connect(fd, addr, alen);
}

// The unpacked image is detected by the prologue of the SHA-512 transform at
// RVA 0x1bd00d (48 8b f9 = mov %rcx,%rdi).  Before the protector unpacks it the
// bytes are encrypted, so we wait for the known sequence.
static int code_ready(void)
{
    if (!g_base) return 0;
    const unsigned char *p = (const unsigned char *)(uintptr_t)(g_base + 0x1bd00d);
    return p[0] == 0x48 && p[1] == 0x8b && p[2] == 0xf9;
}

static void *install_worker(void *arg)
{
    (void)arg;
    if (g_install_now) return NULL;
    open_outputs();
    setup_sigtrap();
    for (int i = 0; i < 1200 && !g_base; ++i) { find_base(); if (!g_base) usleep(50000); }
    if (!g_base) return NULL;
    install_hooks();
    if (!g_logfd) return NULL;
    for (int i = 0; i < 6000; ++i) {
        if (patch_sites()) break;
        usleep(50000);
    }
    pthread_t vt;
    if (pthread_create(&vt, NULL, verify_worker, NULL) == 0) pthread_detach(vt);
    return NULL;
}

// ---- setup ---------------------------------------------------------------
__attribute__((constructor))
static void init(void)
{
    const char *o = getenv("HK_OUT");
    const char *c = getenv("HK_CAP");     if (c) g_cap = atoi(c);
    const char *m = getenv("HK_MAXHITS"); if (m) g_maxhits = atol(m);
    const char *p = getenv("HK_TRIGGER_PORT"); if (p) g_trigger_port = atoi(p);
    const char *n = getenv("HK_INSTALL_NOW"); if (n) g_install_now = atoi(n);
    const char *L = getenv("HK_LIST");
    if (o && *o) {
        syscall(SYS_mkdirat, AT_FDCWD, o, 0755);
    }
    if (L) {
        char buf[MAXLIST]; snprintf(buf, sizeof buf, "%s", L);
        char *save = NULL;
        for (char *tok = strtok_r(buf, ";", &save); tok && g_nh < MAXHOOK; tok = strtok_r(NULL, ";", &save)) {
            struct hook *hk = &g_h[g_nh];
            memset(hk, 0, sizeof *hk);
            hk->ptr_reg = -1; hk->len_reg = -1;
            size_t tl = strlen(tok);
            if (tl && tok[tl - 1] == '!') { tok[tl - 1] = 0; hk->once = 1; }
            char *colon = strchr(tok, ':');
            if (colon) *colon = 0;
            hk->rva = strtoull(tok, NULL, 0);
            if (colon) {
                char *f = colon + 1;
                char *f1 = strchr(f, ':'); if (f1) *f1 = 0;
                hk->ptr_reg = regidx(f[0]);
                if (f1) {
                    char *g2 = f1 + 1;
                    char *f2 = strchr(g2, ':'); if (f2) *f2 = 0;
                    hk->ptr_off = strtol(g2, NULL, 0);
                    if (f2) {
                        char *lens = f2 + 1;
                        char *star = strchr(lens, '*');
                        if (star) {
                            *star = 0;
                            hk->len_reg = regidx(lens[0]);
                            hk->len_scale = strtol(star + 1, NULL, 0);
                        } else if ((lens[0] >= '0' && lens[0] <= '9')) {
                            hk->fixed_len = strtol(lens, NULL, 0);
                        } else {
                            hk->len_reg = regidx(lens[0]);
                            hk->len_scale = 1;
                        }
                    }
                }
            }
            ++g_nh;
        }
    }

    // signal handler + alt stack
    static char alt[1 << 16];
    stack_t ss; ss.ss_sp = alt; ss.ss_size = sizeof alt; ss.ss_flags = 0;
    sigaltstack(&ss, NULL);
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_trap;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGTRAP, &sa, NULL);

    if (g_install_now) {
        install_hooks();
        patch_sites();
    } else if (g_nh) {
        pthread_t t;
        if (pthread_create(&t, NULL, install_worker, NULL) == 0) pthread_detach(t);
    }
}
