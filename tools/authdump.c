// authdump - Wine LD_PRELOAD probe for the WoW world-auth handshake.
//
// It hooks the Linux socket calls that Wine's ws2_32 ultimately uses.  When the
// client sends the world CMSG_AUTH_SESSION (16-byte frame header, type 1,
// opcode 0x46) it:
//   * stores the exact packet in $AUTHD_OUT/auth.bin
//   * sends it (optionally forcing the u64 at offset 20 to 1)
//   * dumps the process' writable memory to $AUTHD_OUT/auth_mem.bin, so the
//     per-session key can be recovered from the client itself
// When the server's SMSG_AUTH_CHALLENGE (type 0, opcode 0x4e) is received it
// stores the buffer in $AUTHD_OUT/challenge.bin.  The server's auth response
// (opcode 0x47) is stored in $AUTHD_OUT/authresp.bin.
//
// Version data:
//   AUTHD_CONFIG=/path/authdump-71319.cfg   (or AUTHD_VERSION=71319, which
//   looks for authdump-71319.cfg in $AUTHD_OUT, the cwd, or tools/).
//   The config keys are build=, global_key=, cn_key=, and
//   auth_check_seed=.  No recompile is needed when a build changes.
//
// Build:
//   gcc -shared -fPIC -O2 -pthread -o authdump.so authdump.c -ldl -lcrypto
// Use:
//   AUTHD_OUT=/tmp/authtrace AUTHD_MEM=1 AUTHD_U64=1 \
//     LD_PRELOAD=$PWD/authdump.so wine ./wowlaunch.exe --region CN --global-on-cn
//
// Oracle / recovery options:
//   AUTHD_CHAL/AUTHD_CHAL2/AUTHD_CHALOFF/AUTHD_CHALTAIL/AUTHD_SEED16
//       rewrite the challenge (48 bytes at offset 16, byte 64 = 1)
//   AUTHD_CHALN=N
//       append N-1 more challenge frames to the same read (one auth per frame)
//   AUTHD_SIG=1
//       sample the game thread with SIGPROF and dump the interrupted stack to
//       sigstack.bin when the crypto routine is hit (this recovered the 16-byte
//       per-build key at [rbp])
//   AUTHD_SIGALL=1
//       with AUTHD_SIG=1, dump every sampled stack to sigstack_<n>.bin instead
//       of waiting for the known 71263 crypto RVAs.  Useful for a new build
//       where the code moved: keyfind tests the collected stack windows.

//   AUTHD_SIGBUDGET=N
//       maximum number of AUTHD_SIGALL samples (default 200).
//   AUTHD_PATCHSTACK=1
//       experimental: with AUTHD_SIG=1, replace the global build key with the CN
//       key inside the sampled stack (the digest is written before the key can
//       be caught reliably; not used by the launcher)
//   AUTHD_PATCHKEY=1
//       experimental: scan writable memory once at challenge time for the global
//       build key and replace it
//   AUTHD_STACKKEY=1
//       continuously scan thread stacks for the global build key and replace it
//       with the CN key (the launcher uses the same idea from the parent
//       process; this in-process version is what proved it)
//   AUTHD_KEEP_DIGEST=1
//       with AUTHD_REWRITE_DIGEST=1, save the connection data but leave the
//       client's original digest untouched, so the login still succeeds.
//   AUTHD_REWRITE_DIGEST=1
//       rewrite CMSG_AUTH_SESSION's 24-byte digest with the CN build key.  The
//       connection object (KeyData at +8, localChallenge at +0x231,
//       serverChallenge at +0x251) is located in writable memory from the real
//       server challenge, so only the wire digest changes; the client's own
//       session/encryption keys stay valid.
//
// The memory dump uses /proc/self/mem, so no ptrace and no process suspension.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <signal.h>
#include <ucontext.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>

#ifndef SYS_pread64
#define SYS_pread64 17
#endif
#ifndef SYS_pwrite64
#define SYS_pwrite64 18
#endif
#ifndef SYS_getdents64
#define SYS_getdents64 217
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0200000
#endif

#define MAXREGION (1024u * 1024u * 1024u)
#define MAXTOTAL  (3ull * 1024ull * 1024ull * 1024ull)
#define CHUNK     (1024u * 1024u)

static ssize_t (*r_send)(int, const void *, size_t, int);
static ssize_t (*r_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*r_sendmsg)(int, const struct msghdr *, int);
static ssize_t (*r_write)(int, const void *, size_t);
static ssize_t (*r_writev)(int, const struct iovec *, int);
static ssize_t (*r_recv)(int, void *, size_t, int);
static ssize_t (*r_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t (*r_recvmsg)(int, struct msghdr *, int);
static ssize_t (*r_read)(int, void *, size_t);

static char g_out[400] = "/tmp/authtrace";
static int  g_mem = 1;
static int  g_stack = 0;
static int  g_exec = 0;
static int  g_modonly = 0;
static int  g_modall = 0;
static int  g_stackdump = 0;
static int  g_smallrw = 0;
static int  g_poll = 0;
static volatile int g_poll_stop = 0;
static int  g_poll_started = 0;
static unsigned long long g_poll_rsp = 0;

static int  g_sig_on = 0;
static int  g_sig_started = 0;
static int  g_sig_signal = 0;
static volatile int g_sig_ready = 0;
static volatile int g_sig_hit = 0;
static volatile unsigned long g_sig_count = 0;
static int g_sig_all = 0;
static int g_sig_now = 0;
static int g_sig_target = 0;
static int g_sig_budget = 200;
static volatile unsigned long g_sig_dumped = 0;
static volatile unsigned long g_sig_patched = 0;
static volatile int g_sig_stop = 0;
static int g_sig_stop_send = 1;
static int g_sig_stream_fd = -1;
static int g_sig_fast = 1;
static int g_patchstack = 0;
static char g_sig_path[512];
static unsigned long long g_sig_bases[16];
static int  g_sig_nbases = 0;
static unsigned long long g_sig_ranges[32][2];
static int  g_sig_nranges = 0;
static unsigned char g_sig_buf[0x40000];
static int  g_modfirst = 0;
static int  g_mod_dumped = 0;
static int  g_zero48 = 0;
static int  g_patch = 0;
static int  g_auth_count = 0;
static int  g_auth_fd = -1;
static int  g_recvlog = 0;
static int  g_recv_count = 0;
static int  g_send_count = 0;
static int  g_scanvals = 0;
static int  g_zerodigest = 0;
static int  g_dosval_set = 0;
static int  g_rewrite_global = 0;
static unsigned long long g_dosval = 0;
static int  g_scankeys = 0;
static int  g_jsonscan = 0;
static volatile int g_jsonscan_done = 0;
static int  g_check_done = 0;
static const char *g_via = "?";
static unsigned char g_chal[48];
static int g_patch_chal = 0;
static int g_chal_off = 16;
static unsigned char g_chal_tail = 1;
static unsigned char g_seed16[16];
static int g_patch_seed = 0;
static unsigned char g_chal2[48];
static int g_have_chal2 = 0;
static int g_chaln = 0;
static int g_patchkey = 0;
static int g_stackkey = 0;
static volatile int g_stackkey_stop = 0;
static volatile unsigned long g_stackkey_patched = 0;
// Version-specific values.  These defaults are the 12.1.7.71263 values; a
// config file (AUTHD_CONFIG, or AUTHD_VERSION + authdump-<version>.cfg) can
// override them without recompiling the probe.
static unsigned char g_global_key[16] = {0x74,0x9c,0xe9,0xa4,0xec,0x5a,0x7f,0x39,0x9b,0x89,0xfc,0x03,0xd5,0x35,0x81,0xca};
static unsigned char g_cn_key[16]     = {0x2b,0xb9,0xdf,0xae,0x49,0xda,0x46,0x55,0x08,0x75,0x76,0xb0,0x6f,0x68,0xeb,0x91};
static int g_have_global_key = 1;
static int g_have_cn_key = 1;
static int g_have_auth_check_seed = 1;
static char g_build[64] = "71263";
static unsigned char g_out_seed[8];
static int g_patch_out_seed = 0;
static unsigned char g_sc[32];
static int g_have_sc = 0;
static int g_rewrite_digest = 0;
static int g_keep_digest = 0;
static unsigned char g_auth_check_seed[32] = {
    0xde,0x3a,0x2a,0x8e,0x6b,0x89,0x52,0x66,0x88,0x9d,0x7e,0x7a,0x77,0x1d,0x5d,0x1f,
    0x4e,0xd9,0x0c,0x23,0x9b,0xcd,0x0e,0xdc,0xd2,0xe8,0x04,0x3a,0x68,0x64,0xc7,0xb0};
static __thread int busy = 0;

static int is_sock(int fd)
{
    struct stat st;
    if (fd < 0) return 0;
    if (fstat(fd, &st) != 0) return 0;
    return S_ISSOCK(st.st_mode) != 0;
}

static int raw_open(const char *path, int flags, int mode)
{
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}

static int out_open(const char *name, int flags)
{
    char p[512];
    snprintf(p, sizeof p, "%s/%s", g_out, name);
    return raw_open(p, flags, 0644);
}

static void raw_write_all(int fd, const void *buf, size_t n)
{
    const char *p = (const char *)buf;
    while (n) {
        ssize_t w = syscall(SYS_write, fd, p, n);
        if (w <= 0) break;
        p += (size_t)w;
        n -= (size_t)w;
    }
}

static void save_file(const char *name, const void *buf, size_t n)
{
    if (!buf || !n) return;
    int fd = out_open(name, O_WRONLY | O_CREAT | O_TRUNC);
    if (fd < 0) return;
    raw_write_all(fd, buf, n);
    syscall(SYS_close, fd);
}

static unsigned u32at(const unsigned char *b) { unsigned v; memcpy(&v, b, 4); return v; }
static unsigned short u16at(const unsigned char *b) { unsigned short v; memcpy(&v, b, 2); return v; }

static int is_auth(const void *buf, size_t len)
{
    if (len < 28) return 0;
    const unsigned char *b = (const unsigned char *)buf;
    return u32at(b) == (unsigned)(len - 16) && u16at(b + 16) == 1 && u16at(b + 18) == 0x46;
}

static int is_challenge(const void *buf, size_t len)
{
    if (len < 20) return 0;
    const unsigned char *b = (const unsigned char *)buf;
    return u32at(b) == (unsigned)(len - 16) && u16at(b + 16) == 0 && u16at(b + 18) == 0x4e;
}

static int is_response(const void *buf, size_t len)
{
    if (len < 20) return 0;
    const unsigned char *b = (const unsigned char *)buf;
    return u32at(b) == (unsigned)(len - 16) && u16at(b + 16) == 0 && u16at(b + 18) == 0x47;
}

static void dump_exec(void)
{
    // The protector decrypts .text only in memory.  Dump large executable
    // mappings (the unpacked PE image) so the game's code can be analysed.
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    int outfd = out_open("exec.bin", O_WRONLY | O_CREAT | O_TRUNC);
    if (mfd < 0 || memfd < 0 || outfd < 0) {
        if (mfd >= 0) syscall(SYS_close, mfd);
        if (memfd >= 0) syscall(SYS_close, memfd);
        if (outfd >= 0) syscall(SYS_close, outfd);
        return;
    }
    static char maps[512 * 1024];
    size_t mn = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
        if (r <= 0) break;
        mn += (size_t)r;
        if (mn + 1 >= sizeof maps) break;
    }
    syscall(SYS_close, mfd);
    maps[mn] = 0;

    char *line = maps;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long start = 0, end = 0;
        char perms[8] = {0};
        int got = sscanf(line, "%llx-%llx %7s", &start, &end, perms);
        if (got == 3 && perms[0] == 'r' && perms[2] == 'x' && end - start > (8ull << 20)) {
            uint64_t h[2] = { start, end - start };
            raw_write_all(outfd, h, sizeof h);
            unsigned long long len = end - start;
            static unsigned char buf[1 << 20];
            for (unsigned long long off = 0; off < len; ) {
                size_t want = (size_t)((len - off) < sizeof buf ? (len - off) : sizeof buf);
                ssize_t r = syscall(SYS_pread64, memfd, buf, want, (off_t)(start + off));
                if (r <= 0) break;
                raw_write_all(outfd, buf, (size_t)r);
                off += (unsigned long long)r;
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    syscall(SYS_close, memfd);
    syscall(SYS_close, outfd);
}

static void dump_stack(const char *suffix)
{
    // Scan the native stack at send() time and report the code return addresses
    // (RVAs into the game image).  Reading stops at the first unmapped page, so
    // a stack that crosses a guard page cannot make the whole dump fail.
    unsigned long long sp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(sp));

    unsigned long long base = 0, isize = 0;
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    static char maps[512 * 1024];
    size_t mn = 0;
    if (mfd >= 0) {
        for (;;) {
            ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
            if (r <= 0) break;
            mn += (size_t)r;
            if (mn + 1 >= sizeof maps) break;
        }
        syscall(SYS_close, mfd);
    }
    maps[mn] = 0;
    for (char *line = maps; line && *line; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) == 3 &&
            perms[2] == 'x' && e - s > isize) {
            isize = e - s;
            base = s;
        }
        if (!nl) break;
        line = nl + 1;
    }

    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    char name[64];
    snprintf(name, sizeof name, "stackrva%s.txt", suffix);
    int outfd = out_open(name, O_WRONLY | O_CREAT | O_TRUNC);
    if (memfd < 0 || outfd < 0 || !base) {
        if (memfd >= 0) syscall(SYS_close, memfd);
        if (outfd >= 0) syscall(SYS_close, outfd);
        return;
    }

    char head[96];
    int hn = snprintf(head, sizeof head, "rsp=%#llx base=%#llx size=%#llx\n",
                      sp, base, isize);
    raw_write_all(outfd, head, (size_t)hn);

    // Only the .text section can hold executable return addresses.
    unsigned long long text_lo = base + 0x1000;
    unsigned long long text_hi = base + 0x4482b4cULL;
    static unsigned char page[4096];
    for (unsigned long long off = 0; off < 65536; off += 4096) {
        ssize_t r = syscall(SYS_pread64, memfd, page, 4096, (off_t)(sp + off));
        if (r <= 0) break;
        int n = (int)r;
        for (int i = 0; i + 8 <= n; i += 8) {
            uint64_t v;
            memcpy(&v, page + i, 8);
            if (v >= text_lo && v < text_hi) {
                char ln[96];
                int l = snprintf(ln, sizeof ln, "off=%#llx rva=%#llx\n",
                                 off + (unsigned long long)i, v - base);
                raw_write_all(outfd, ln, (size_t)l);
            }
        }
    }
    syscall(SYS_close, memfd);
    syscall(SYS_close, outfd);

    char meta[64];
    int m = snprintf(meta, sizeof meta, "rsp=%#llx\n", sp);
    snprintf(name, sizeof name, "stack%s.txt", suffix);
    save_file(name, meta, (size_t)m);
}

static void dump_maps(const char *suffix)
{
    int fd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return;
    static char buf[1 << 20];
    size_t n = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, fd, buf + n, sizeof buf - n - 1);
        if (r <= 0) break;
        n += (size_t)r;
        if (n + 1 >= sizeof buf) break;
    }
    syscall(SYS_close, fd);
    buf[n] = 0;
    char name[64];
    snprintf(name, sizeof name, "maps%s.txt", suffix);
    save_file(name, buf, n);
}

static void dump_memory(const char *suffix)
{
    dump_maps(suffix);
    if (!g_mem) return;

    char memname[64], metaname[64];
    snprintf(memname, sizeof memname, "auth_mem%s.bin", suffix);
    snprintf(metaname, sizeof metaname, "auth_mem%s.txt", suffix);

    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    int outfd = out_open(memname, O_WRONLY | O_CREAT | O_TRUNC);
    if (mfd < 0 || memfd < 0 || outfd < 0) {
        if (mfd >= 0) syscall(SYS_close, mfd);
        if (memfd >= 0) syscall(SYS_close, memfd);
        if (outfd >= 0) syscall(SYS_close, outfd);
        return;
    }

    static char maps[512 * 1024];
    size_t mn = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
        if (r <= 0) break;
        mn += (size_t)r;
        if (mn + 1 >= sizeof maps) break;
    }
    syscall(SYS_close, mfd);
    maps[mn] = 0;

    unsigned long long total = 0;
    char *line = maps;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;

        unsigned long long start = 0, end = 0;
        char perms[8] = {0};
        char name[256] = {0};
        int got = sscanf(line, "%llx-%llx %7s %*s %*s %*s %255[^\n]", &start, &end, perms, name);
        if (got >= 3 && perms[0] == 'r' &&
            (g_modall ? (strstr(name, "wine-mapping") != NULL)
                      : (perms[1] == 'w' &&
                         (!g_modonly || strstr(name, "wine-mapping") != NULL ||
                          (g_smallrw && name[0] == 0 && (end - start) <= (16ull << 20)))))) {
            unsigned long long len = end - start;
            if (len > 0 && len <= MAXREGION && total < MAXTOTAL &&
                strstr(name, "[vvar]") == NULL && strstr(name, "[vsyscall]") == NULL) {
                // Walk page by page and keep only non-zero pages.  The game's
                // .data/BSS is ~683 MiB but almost entirely zero; the live
                // globals (and the session key) are a few MiB.
                static unsigned char page[4096];
                for (unsigned long long off = 0; off < len; off += 4096) {
                    if (total >= MAXTOTAL) break;
                    size_t want = (size_t)((len - off) < 4096 ? (len - off) : 4096);
                    ssize_t r = syscall(SYS_pread64, memfd, page, want, (off_t)(start + off));
                    if (r <= 0) break;
                    int nz = 0;
                    for (ssize_t i = 0; i < r; i++) { if (page[i]) { nz = 1; break; } }
                    if (!nz) continue;
                    uint64_t h[3];
                    h[0] = (uint64_t)(start + off);
                    h[1] = (uint64_t)r;
                    h[2] = (uint64_t)strlen(name);
                    raw_write_all(outfd, h, sizeof h);
                    raw_write_all(outfd, name, (size_t)h[2]);
                    raw_write_all(outfd, page, (size_t)r);
                    total += (unsigned long long)r;
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    syscall(SYS_close, memfd);
    syscall(SYS_close, outfd);

    char meta[128];
    int m = snprintf(meta, sizeof meta, "total=%llu\n", total);
    save_file(metaname, meta, (size_t)m);
}

static void dump_stack_mem(const char *suffix)
{
    unsigned long long rsp;
    __asm__ volatile("mov %%rsp,%0" : "=r"(rsp));

    static char maps[512 * 1024];
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd < 0) return;
    size_t mn = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
        if (r <= 0) break;
        mn += (size_t)r;
        if (mn + 1 >= sizeof maps) break;
    }
    syscall(SYS_close, mfd);
    maps[mn] = 0;

    unsigned long long start = 0, end = 0;
    int found = 0;
    for (char *line = maps; line && *line; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) == 3 &&
            perms[0] == 'r' && perms[1] == 'w' && s <= rsp && rsp < e) {
            start = s; end = e; found = 1; break;
        }
        if (!nl) break;
        line = nl + 1;
    }
    if (!found) return;

    unsigned long long lo = rsp & ~0xfffULL;
    if (lo < start) lo = start;
    unsigned long long len = end - lo;
    if (len == 0 || len > (64ULL << 20)) return;

    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    char nm[64];
    snprintf(nm, sizeof nm, "stackmem%s.bin", suffix);
    int outfd = out_open(nm, O_WRONLY | O_CREAT | O_TRUNC);
    if (memfd < 0 || outfd < 0) {
        if (memfd >= 0) syscall(SYS_close, memfd);
        if (outfd >= 0) syscall(SYS_close, outfd);
        return;
    }
    uint64_t h[2] = { lo, len };
    raw_write_all(outfd, h, sizeof h);
    static unsigned char page[4096];
    for (unsigned long long off = 0; off < len; off += 4096) {
        size_t want = (size_t)((len - off) < 4096 ? (len - off) : 4096);
        ssize_t r = syscall(SYS_pread64, memfd, page, want, (off_t)(lo + off));
        if (r <= 0) break;
        raw_write_all(outfd, page, (size_t)r);
    }
    syscall(SYS_close, memfd);
    syscall(SYS_close, outfd);
}

static void *poll_handler_stack(void *arg)
{
    (void)arg;
    // Parse maps: find module r-xp bases and anonymous thread stacks.
    static char maps[512 * 1024];
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd < 0) return NULL;
    size_t mn = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
        if (r <= 0) break;
        mn += (size_t)r;
        if (mn + 1 >= sizeof maps) break;
    }
    syscall(SYS_close, mfd);
    maps[mn] = 0;

    unsigned long long bases[16]; int nb = 0;
    unsigned long long stk[512]; unsigned long long stke[512]; int ns = 0;
    for (char *line = maps; line && *line; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0, off = 0;
        char perms[8] = {0}, name[256] = {0};
        int got = sscanf(line, "%llx-%llx %7s %llx %*s %*s %255[^\n]", &s, &e, perms, &off, name);
        if (got >= 4) {
            if (perms[0] == 'r' && perms[2] == 'x' && off == 0 &&
                strstr(name, "wine-mapping") && (e - s) >= 0x1000000 && nb < 16)
                bases[nb++] = s;
            if (perms[0] == 'r' && perms[1] == 'w' && name[0] == 0 &&
                (e - s) >= 0x20000 && (e - s) <= 0x400000 && ns < 512) {
                if (g_poll_rsp >= s && g_poll_rsp < e) {
                    stk[0] = s; stke[0] = e; ns = 1;
                } else if (ns == 0) {
                    stk[ns] = s; stke[ns] = e; ns++;
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    fprintf(stderr, "poll: bases=%d stacks=%d\n", nb, ns);
    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    if (memfd < 0) return NULL;
    static unsigned char page[0x400000];
    struct timespec t0, tn;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int iter = 0; iter < 200000 && !g_poll_stop; iter++) {
        for (int i = 0; i < ns && !g_poll_stop; i++) {
            unsigned long long len = stke[i] - stk[i];
            unsigned long long win = len < sizeof page ? len : sizeof page;
            unsigned long long lo = stke[i] - win;
            ssize_t r = syscall(SYS_pread64, memfd, page, (size_t)win, (off_t)lo);
            if (r <= 0) continue;
            for (ssize_t o = 0; o + 8 <= r; o += 8) {
                unsigned long long v;
                memcpy(&v, page + o, 8);
                for (int b = 0; b < nb; b++) {
                    unsigned long long d = v - bases[b];
                    if (d >= 0x216777cULL && d < 0x2167cb0ULL) {
                        char nm[64];
                        snprintf(nm, sizeof nm, "stackhit_%d.bin", i);
                        int ofd = out_open(nm, O_WRONLY | O_CREAT | O_TRUNC);
                        if (ofd >= 0) {
                            uint64_t h[2] = { lo, win };
                            raw_write_all(ofd, h, sizeof h);
                            raw_write_all(ofd, page, (size_t)r);
                            syscall(SYS_close, ofd);
                        }
                        fprintf(stderr, "poll: HIT stack %d at %#llx (ret %#llx)\n", i, lo + o, v);
                        g_poll_stop = 1;
                        break;
                    }
                }
            }
        }
        // small yield every few iterations
        if ((iter & 7) == 0) {
            struct timespec req = {0, 100000}; // 100us
            nanosleep(&req, NULL);
        }
        clock_gettime(CLOCK_MONOTONIC, &tn);
        if (tn.tv_sec - t0.tv_sec >= 2) break;
    }
    syscall(SYS_close, memfd);
    fprintf(stderr, "poll: done\n");
    return NULL;
}

static void start_poll(void)
{
    if (!g_poll || g_poll_started) return;
    g_poll_started = 1;
    __asm__ volatile("mov %%rsp,%0" : "=r"(g_poll_rsp));
    pthread_t th;
    pthread_create(&th, NULL, poll_handler_stack, NULL);
    pthread_detach(th);
}

static void sig_sample(int sig, siginfo_t *si, void *vp)
{
    (void)sig; (void)si;
    g_sig_count++;
    if (g_sig_hit) return;
    ucontext_t *uc = (ucontext_t *)vp;
    unsigned long long rip = (unsigned long long)uc->uc_mcontext.gregs[REG_RIP];
    int in = 0;
    for (int i = 0; i < g_sig_nbases && !in; i++) {
        unsigned long long d = rip - g_sig_bases[i];
        for (int r = 0; r < g_sig_nranges; r++) {
            if (d >= g_sig_ranges[r][0] && d < g_sig_ranges[r][1]) { in = 1; break; }
        }
    }
    unsigned long long rsp = (unsigned long long)uc->uc_mcontext.gregs[REG_RSP];
    unsigned long long rbp = (unsigned long long)uc->uc_mcontext.gregs[REG_RBP];
    if (g_sig_all) {
        // Only dump samples that landed in a configured crypto range.  Keep
        // the stack window small and append the buffers pointed at by the
        // argument registers; the KeyData||buildKey buffer is usually one of
        // them.
        if (!in) return;
        unsigned long idx = __sync_fetch_and_add(&g_sig_dumped, 1);
        if (idx >= (unsigned long)g_sig_budget) return;
        if (g_sig_fast && g_sig_stream_fd >= 0) {
            // Hot path: one stack page plus rsp, appended to a single file.
            // No open/pread/close per sample, so this can keep up with a
            // sub-millisecond proof computation.
            unsigned char rec[8 + 8 + 4096];
            memcpy(rec, &rip, 8);
            memcpy(rec + 8, &rsp, 8);
            memcpy(rec + 16, (void *)(rsp & ~0xfffULL), 4096);
            syscall(SYS_write, g_sig_stream_fd, rec, sizeof rec);
            return;
        }
        unsigned long long rax = (unsigned long long)uc->uc_mcontext.gregs[REG_RAX];
        unsigned long long rbx = (unsigned long long)uc->uc_mcontext.gregs[REG_RBX];
        unsigned long long rcx = (unsigned long long)uc->uc_mcontext.gregs[REG_RCX];
        unsigned long long rdx = (unsigned long long)uc->uc_mcontext.gregs[REG_RDX];
        unsigned long long rsi = (unsigned long long)uc->uc_mcontext.gregs[REG_RSI];
        unsigned long long rdi = (unsigned long long)uc->uc_mcontext.gregs[REG_RDI];
        unsigned long long r8 = (unsigned long long)uc->uc_mcontext.gregs[REG_R8];
        unsigned long long r9 = (unsigned long long)uc->uc_mcontext.gregs[REG_R9];
        int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
        char path[512];
        snprintf(path, sizeof path, "%s/sigstack_%lu.bin", g_out, idx);
        int ofd = raw_open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (memfd >= 0 && ofd >= 0) {
            uint64_t hdr[8] = { rip, rsp, rbp, rax, rbx, rcx, rdx, rsi };
            raw_write_all(ofd, hdr, sizeof hdr);
            unsigned char small[4096];
            ssize_t r = syscall(SYS_pread64, memfd, small, sizeof small,
                                (off_t)(rsp & ~0xfffULL));
            if (r > 0) raw_write_all(ofd, small, (size_t)r);
            unsigned long long regs[6] = { rcx, rdx, rsi, rdi, r8, r9 };
            for (int i = 0; i < 6; i++) {
                unsigned long long a = regs[i];
                if (a < 0x10000ULL || a > 0x00007fffffffffffULL) continue;
                unsigned char b[256];
                ssize_t rr = syscall(SYS_pread64, memfd, b, sizeof b, (off_t)a);
                if (rr <= 0) continue;
                uint64_t rh[2] = { a, (uint64_t)rr };
                raw_write_all(ofd, rh, sizeof rh);
                raw_write_all(ofd, b, (size_t)rr);
            }
            if (uc->uc_mcontext.fpregs) {
                unsigned char xmm[256];
                memcpy(xmm, (unsigned char *)uc->uc_mcontext.fpregs + 0xA0, sizeof xmm);
                raw_write_all(ofd, xmm, sizeof xmm);
            }
        }
        if (memfd >= 0) syscall(SYS_close, memfd);
        if (ofd >= 0) syscall(SYS_close, ofd);
        return;
    }
    if (g_patchstack) {
        int mfd2 = raw_open("/proc/self/mem", O_RDWR, 0);
        if (mfd2 >= 0) {
            unsigned char win[0x4000 + 16];
            unsigned long long lo = rsp & ~0xfffULL;
            ssize_t r = syscall(SYS_pread64, mfd2, win, sizeof win, (off_t)lo);
            if (r > 0) {
                for (ssize_t i = 0; i + 16 <= r; i++) {
                    if (memcmp(win + i, g_global_key, 16) == 0) {
                        syscall(SYS_pwrite64, mfd2, g_cn_key, 16, (off_t)(lo + i));
                        g_sig_patched++;
                    }
                }
            }
            syscall(SYS_close, mfd2);
        }
        return;
    }
    if (!in && !g_patchstack) {
        int mfd3 = raw_open("/proc/self/mem", O_RDONLY, 0);
        if (mfd3 >= 0) {
            unsigned char w[0x1000 + 16];
            unsigned long long lo = rsp > 0x800 ? rsp - 0x800 : rsp;
            ssize_t rr = syscall(SYS_pread64, mfd3, w, sizeof w, (off_t)lo);
            if (rr > 0) {
                for (ssize_t i = 0; i + 16 <= rr; i++) {
                    if (memcmp(w + i, g_global_key, 16) == 0) { in = 1; break; }
                }
            }
            syscall(SYS_close, mfd3);
        }
    }
    if (!in) return;
    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    int ofd = memfd >= 0 ? raw_open(g_sig_path, O_WRONLY | O_CREAT | O_TRUNC, 0644) : -1;
    if (memfd < 0 || ofd < 0) {
        if (memfd >= 0) syscall(SYS_close, memfd);
        if (ofd >= 0) syscall(SYS_close, ofd);
        return;
    }
    uint64_t hdr[8];
    hdr[0] = rip; hdr[1] = rsp; hdr[2] = rbp;
    hdr[3] = (unsigned long long)uc->uc_mcontext.gregs[REG_RAX];
    hdr[4] = (unsigned long long)uc->uc_mcontext.gregs[REG_RBX];
    hdr[5] = (unsigned long long)uc->uc_mcontext.gregs[REG_RCX];
    hdr[6] = (unsigned long long)uc->uc_mcontext.gregs[REG_RDX];
    hdr[7] = (unsigned long long)uc->uc_mcontext.gregs[REG_RSI];
    raw_write_all(ofd, hdr, sizeof hdr);
    ssize_t r = syscall(SYS_pread64, memfd, g_sig_buf, sizeof g_sig_buf, (off_t)(rsp & ~0xfffULL));
    if (r > 0) raw_write_all(ofd, g_sig_buf, (size_t)r);
    // The SHA-512 data pointer often points at KeyData||buildKey, which is not
    // on the stack.  Append the small buffers referenced by the argument
    // registers so an offline search can find the key directly.
    {
        unsigned long long regs[6] = {
            (unsigned long long)uc->uc_mcontext.gregs[REG_RCX],
            (unsigned long long)uc->uc_mcontext.gregs[REG_RDX],
            (unsigned long long)uc->uc_mcontext.gregs[REG_RSI],
            (unsigned long long)uc->uc_mcontext.gregs[REG_RDI],
            (unsigned long long)uc->uc_mcontext.gregs[REG_R8],
            (unsigned long long)uc->uc_mcontext.gregs[REG_R9]};
        for (int i = 0; i < 6; i++) {
            unsigned long long a = regs[i];
            if (a < 0x10000ULL || a > 0x00007fffffffffffULL) continue;
            unsigned char b[256];
            ssize_t rr = syscall(SYS_pread64, memfd, b, sizeof b, (off_t)a);
            if (rr <= 0) continue;
            uint64_t rh[2] = { a, (uint64_t)rr };
            raw_write_all(ofd, rh, sizeof rh);
            raw_write_all(ofd, b, (size_t)rr);
        }
        if (uc->uc_mcontext.fpregs) {
            unsigned char xmm[256];
            memcpy(xmm, (unsigned char *)uc->uc_mcontext.fpregs + 0xA0, sizeof xmm);
            raw_write_all(ofd, xmm, sizeof xmm);
        }
    }
    syscall(SYS_close, memfd);
    syscall(SYS_close, ofd);
    g_sig_hit = 1;
}

static int collect_tids(int *tids, int max)
{
    int n = 0;
    int tfd = raw_open("/proc/self/task", O_RDONLY | O_DIRECTORY, 0);
    if (tfd >= 0) {
        char dbuf[4096];
        long r;
        while ((r = syscall(SYS_getdents64, tfd, dbuf, sizeof dbuf)) > 0) {
            for (long off = 0; off < r; ) {
                struct { uint64_t ino; int64_t off; unsigned short reclen; unsigned char type; char name[]; } *d =
                    (void *)(dbuf + off);
                int v = atoi(d->name);
                if (v > 0 && n < max) tids[n++] = v;
                off += d->reclen;
            }
        }
        syscall(SYS_close, tfd);
    }
    return n;
}

static void *sig_sender(void *arg)
{
    int tid = (int)(long)arg;
    int pid = (int)syscall(SYS_getpid);
    static char maps[512 * 1024];
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd >= 0) {
        size_t mn = 0;
        for (;;) {
            ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
            if (r <= 0) break;
            mn += (size_t)r;
            if (mn + 1 >= sizeof maps) break;
        }
        syscall(SYS_close, mfd);
        maps[mn] = 0;
        for (char *line = maps; line && *line; ) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = 0;
            unsigned long long s = 0, e = 0, off = 0;
            char perms[8] = {0}, name[256] = {0};
            int got = sscanf(line, "%llx-%llx %7s %llx %*s %*s %255[^\n]", &s, &e, perms, &off, name);
            // Any large executable mapping can be the game image.  Older
            // builds were mapped from a memfd ("wine-mapping") at offset 0; a
            // copied WowCN.exe is backed by a normal file and Wine maps its
            // .text section at the section's file offset, so neither the name
            // nor a zero offset can be required.
            (void)off;
            if (got >= 4 && perms[0] == 'r' && perms[2] == 'x' &&
                (e - s) >= 0x2000000 && g_sig_nbases < 16)
                g_sig_bases[g_sig_nbases++] = s;
            if (!nl) break;
            line = nl + 1;
        }
    }
    g_sig_ready = 1;
    fprintf(stderr, "authdump: sig bases=%d", g_sig_nbases);
    for (int bi = 0; bi < g_sig_nbases; bi++)
        fprintf(stderr, " %#llx", g_sig_bases[bi]);
    fprintf(stderr, "\n");
    int tids[512];
    int ntids = collect_tids(tids, 512);
    if (!ntids) { tids[0] = tid; ntids = 1; }
    fprintf(stderr, "authdump: sig tids=%d\n", ntids);
    // The proof runs on the thread that received the challenge and calls
    // send().  Round-robin delivery across every thread dilutes the sampler by
    // the process thread count; AUTHD_SIG_TARGET=1 pins delivery to this
    // thread.  Fall back to all threads when the proof may be elsewhere.
    if (g_sig_target) { tids[0] = tid; ntids = 1; }
    struct timespec t0, tn;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (long i = 0; !g_sig_hit && !g_sig_stop &&
                    (!g_sig_all || g_sig_dumped < (unsigned long)g_sig_budget); i++) {
        // The tid list was originally snapshotted once.  If the client creates
        // a proof worker after the challenge, that thread was never signalled;
        // refresh often enough to pick up new threads.
        if ((i & 0x3ff) == 0) {
            int nn = collect_tids(tids, 512);
            if (nn) ntids = nn;
            if (g_sig_target) { tids[0] = tid; ntids = 1; }
        }
        syscall(SYS_tgkill, pid, tids[i % ntids], g_sig_signal);
        if ((i & 0xffff) == 0) {
            clock_gettime(CLOCK_MONOTONIC, &tn);
            long const limit = g_sig_all ? 5000000000L : 500000000L;
            if (tn.tv_sec > t0.tv_sec ||
                (tn.tv_sec == t0.tv_sec && tn.tv_nsec - t0.tv_nsec >= limit))
                break;
        }
    }
    return NULL;
}

static void start_sig(void)
{
    if (!g_sig_on || g_sig_started) return;
    g_sig_started = 1;
    snprintf(g_sig_path, sizeof g_sig_path, "%s/sigstack.bin", g_out);
    if (g_sig_all) {
        snprintf(g_sig_path, sizeof g_sig_path, "%s/sigstream.bin", g_out);
        g_sig_stream_fd = raw_open(g_sig_path, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
    }
    g_sig_signal = g_sig_now ? SIGUSR1 : SIGPROF;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = sig_sample;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sigaction(g_sig_signal, &sa, NULL);
    int tid = (int)syscall(SYS_gettid);
    pthread_t th;
    pthread_create(&th, NULL, sig_sender, (void *)(long)tid);
    pthread_detach(th);
    while (!g_sig_ready) { /* spin until the sampler is live */ }
}

static int g_scanning = 0;

// Locate the world connection object and replace the 24-byte digest in the
// outgoing CMSG_AUTH_SESSION with the digest the CN server expects.
//
// The connection object (from the client's own layout) holds:
//   +0x008  KeyData[64] = clientSecret || JoinSecret
//   +0x231  localChallenge[32]
//   +0x251  serverChallenge[32]
// so the object is found by scanning writable memory for the real server
// challenge and validating the local challenge next to it.  Only the wire
// digest is rewritten; the client keeps using the same KeyData for its session
// and encryption keys, which do not depend on the build key.
static int rewrite_wire_digest(unsigned char *packet, size_t len)
{
    if (!g_have_sc || len < 96 || g_scanning) return 0;
    g_scanning = 1;

    const unsigned char *lc = packet + 40;   // payload[20..52]
    unsigned char *dg = packet + 72;         // payload[52..76]

    int found = 0;
    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    char *maps = (char *)malloc(1024 * 1024);
    unsigned char *chunk = (unsigned char *)malloc(CHUNK + 64);
    unsigned char rec[0x2c0];
    if (memfd < 0 || mfd < 0 || !maps || !chunk) { /* nothing to scan */ }

    if (memfd >= 0 && mfd >= 0 && maps && chunk) {
        size_t mn = 0;
        for (;;) {
            ssize_t r = syscall(SYS_read, mfd, maps + mn, 1024 * 1024 - mn - 1);
            if (r <= 0) break;
            mn += (size_t)r;
            if (mn + 1 >= 1024 * 1024) break;
        }
        maps[mn] = 0;

        for (char *line = maps; line && *line && !found; ) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = 0;
            unsigned long long s = 0, e = 0;
            char perms[8] = {0};
            if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) == 3 &&
                perms[0] == 'r' && perms[1] == 'w') {
                unsigned long long rlen = e - s;
                for (unsigned long long off = 0; off < rlen && !found; off += CHUNK) {
                    size_t main = (size_t)((rlen - off) < CHUNK ? (rlen - off) : CHUNK);
                    ssize_t r = syscall(SYS_pread64, memfd, chunk, main, (off_t)(s + off));
                    if (r <= 0) break;
                    size_t scanlen = (size_t)r;
                    unsigned char *q = chunk;
                    for (;;) {
                        size_t done = (size_t)(q - chunk);
                        if (done + 32 > scanlen) break;
                        unsigned char *hit = memmem(q, scanlen - done, g_sc, 32);
                        if (!hit) break;
                        unsigned long long A = s + off + (unsigned long long)(hit - chunk);
                        for (int idx = 0; idx < 4 && !found; idx++) {
                            unsigned long long p = A - (unsigned long long)idx * 0x148 - 0x251;
                            if (A < (unsigned long long)idx * 0x148 + 0x251) continue;
                            ssize_t rr = syscall(SYS_pread64, memfd, rec, sizeof rec, (off_t)p);
                            if (rr != (ssize_t)sizeof rec) continue;
                            if (memcmp(rec + 0x231, lc, 32) != 0) continue;
                            if (memcmp(rec + 0x251, g_sc, 32) != 0) continue;

                            unsigned char dkin[80], dk[64], msg[96], out[64];
                            memcpy(msg, lc, 32);
                            memcpy(msg + 32, g_sc, 32);
                            memcpy(msg + 64, g_auth_check_seed, 32);
                            unsigned int ol = 0;

                            // Sanity check: the KeyData we found must reproduce the
                            // packet's existing (global-key) digest.
                            unsigned char gout[64], gdk[64];
                            memcpy(dkin, rec + 8, 64);
                            memcpy(dkin + 64, g_global_key, 16);
                            SHA512(dkin, sizeof dkin, gdk);
                            HMAC(EVP_sha512(), gdk, sizeof gdk, msg, sizeof msg, gout, &ol);
                            int global_ok = memcmp(gout, dg, 24) == 0;

                            memcpy(dkin, rec + 8, 64);
                            memcpy(dkin + 64, g_rewrite_global ? g_global_key : g_cn_key, 16);
                            SHA512(dkin, sizeof dkin, dk);
                            HMAC(EVP_sha512(), dk, sizeof dk, msg, sizeof msg, out, &ol);
                            int cn_match = memcmp(out, dg, 24) == 0;
                            if (!g_keep_digest)
                                memcpy(dg, out, 24);

                            save_file("conn_keydata.bin", rec + 8, 64);
                            save_file("conn_sc.bin", g_sc, 32);
                            save_file("conn_lc.bin", lc, 32);
                            save_file("conn_rewritten.bin", packet, len);
                            fprintf(stderr,
                                    "rewrite: conn %#llx keydata %02x%02x%02x%02x global_match=%d cn_match=%d "
                                    "global %02x%02x%02x%02x cn %02x%02x%02x%02x\n",
                                    (unsigned long long)p, rec[8], rec[9], rec[10], rec[11],
                                    global_ok, cn_match, gout[0], gout[1], gout[2], gout[3],
                                    out[0], out[1], out[2], out[3]);
                            found = 1;
                        }
                        q = hit + 1;
                    }
                }
            }
            if (!nl) break;
            line = nl + 1;
        }
    }
    if (maps) free(maps);
    if (chunk) free(chunk);
    if (memfd >= 0) syscall(SYS_close, memfd);
    if (mfd >= 0) syscall(SYS_close, mfd);
    g_scanning = 0;
    if (!found) fprintf(stderr, "rewrite: connection object not found\n");
    return found;
}

static void scan_values(void);
static void scan_keys(void);

static ssize_t do_send(int fd, const void *buf, size_t len, int flags,
                       ssize_t (*real)(int, const void *, size_t, int))
{
    int const n = g_auth_count++;
    if (n == 0) { g_auth_fd = fd; if (g_sig_stop_send) g_sig_stop = 1; }
    {
        char peer[64] = {0};
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        if (getpeername(fd, (struct sockaddr *)&ss, &sl) == 0) {
            if (ss.ss_family == 2) {
                struct sockaddr_in *a = (struct sockaddr_in *)&ss;
                unsigned char *b = (unsigned char *)&a->sin_addr;
                snprintf(peer, sizeof peer, "%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3], ntohs(a->sin_port));
            } else if (ss.ss_family == 10) {
                struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
                snprintf(peer, sizeof peer, "[ipv6]:%u", ntohs(a->sin6_port));
            }
        }
        char meta[224];
        int m = snprintf(meta, sizeof meta, "index=%d fd=%d len=%zu buf=%p u64=%llu via=%s peer=%s\n",
                         n, fd, len, buf, (unsigned long long)(len >= 28 ?
                             *(const uint64_t *)((const unsigned char *)buf + 20) : 0),
                         g_via, peer);
        char nm[64];
        snprintf(nm, sizeof nm, "auth%d.txt", n);
        save_file(nm, meta, (size_t)m);
        snprintf(nm, sizeof nm, "auth%d.bin", n);
        save_file(nm, buf, len);
        if (n == 0) {
            save_file("auth.txt", meta, (size_t)m);
            save_file("auth.bin", buf, len);
        }
    }

    const void *sendbuf = buf;
    void *tmp = NULL;
    if ((g_patch || g_zero48 || g_patch_out_seed || g_rewrite_digest || g_zerodigest || g_dosval_set) && len >= 96) {
        tmp = malloc(len);
        if (tmp) {
            memcpy(tmp, buf, len);
            if (g_patch) {
                uint64_t one = 1;
                memcpy((char *)tmp + 20, &one, 8);
            }
            if (g_zero48) {
                // payload starts at 20; the 48-byte proof is payload[28..76].
                memset((char *)tmp + 48, 0, 48);
            }
            if (g_patch_out_seed)
                memcpy((char *)tmp + 0x28, g_out_seed, 8);
            if (g_zerodigest)
                memset((char *)tmp + 72, 0, 24);
            if (g_dosval_set)
                memcpy((char *)tmp + 20, &g_dosval, 8);
            if (g_rewrite_digest)
                rewrite_wire_digest((unsigned char *)tmp, len);
            sendbuf = tmp;
        }
    }

    // Dump before the packet leaves: the key that produced the proof is still
    // live at this point.  After send() returns the client may already be
    // tearing the session state down.  Capture the first two auth sends.
    if (n == 0 && g_scanvals) scan_values();
    if (n == 0 && g_scankeys) scan_keys();
    if (n < 2) {
        fprintf(stderr, "tid send %d sigcount %lu patched %lu\n", (int)syscall(SYS_gettid), g_sig_count, g_sig_patched);
        if (g_stack) dump_stack(n == 0 ? "" : "2");
        if (g_stackdump && n == 0) dump_stack_mem("");
        if (g_exec && n == 0) dump_exec();
        dump_memory(n == 0 ? "" : "2");
    }

    if (getenv("AUTHD_DROP_AUTH")) {
        if (tmp) free(tmp);
        fprintf(stderr, "authdump: dropped auth send (donor capture)\n");
        return (ssize_t)len;
    }

    ssize_t r = real(fd, sendbuf, len, flags);

    if (tmp) free(tmp);
    return r;
}

static int scan_json_once(void)
{
    static char maps[512 * 1024];
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd < 0) return 0;
    size_t mn = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
        if (r <= 0) break;
        mn += (size_t)r;
        if (mn + 1 >= sizeof maps) break;
    }
    syscall(SYS_close, mfd);
    maps[mn] = 0;

    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    if (memfd < 0) return 0;
    unsigned char *buf = malloc(1 << 20);
    if (!buf) { syscall(SYS_close, memfd); return 0; }
    static unsigned char const pat[] = "\"platform\":";
    int found = 0;
    unsigned long long total = 0;

    for (char *line = maps; line && *line; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        char path[256] = {0};
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %255[^\n]", &s, &e, perms, path) >= 3 &&
            perms[0] == 'r' && perms[1] == 'w') {
            unsigned long long len = e - s;
            if (len > (512ull << 20)) len = 512ull << 20;
            if (total > (2ull << 30)) break;
            total += len;
            for (unsigned long long off = 0; off < len; off += (1 << 20) - 32) {
                size_t want = (size_t)((len - off) < ((1u << 20) - 32) ? (len - off) : ((1u << 20) - 32));
                ssize_t r = syscall(SYS_pread64, memfd, buf, want, (off_t)(s + off));
                if (r <= 0) break;
                for (ssize_t i = 0; i + (ssize_t)sizeof pat <= r; i++) {
                    if (!memcmp(buf + i, pat, sizeof pat - 1)) {
                        unsigned long long a = s + off + i;
                        unsigned char ctx[4096];
                        ssize_t cr = syscall(SYS_pread64, memfd, ctx, sizeof ctx, (off_t)(a > 512 ? a - 512 : 0));
                        if (cr > 0) {
                            char nm[64];
                            snprintf(nm, sizeof nm, "clientinfo%d.bin", found);
                            save_file(nm, ctx, (size_t)cr);
                        }
                        fprintf(stderr, "jsonscan hit at %#llx %s\n", a, path);
                        found++;
                    }
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    free(buf);
    syscall(SYS_close, memfd);
    if (found) fprintf(stderr, "jsonscan found %d\n", found);
    return found;
}

static void *jsonscan_thread(void *arg)
{
    (void)arg;
    while (!g_jsonscan_done) {
        if (scan_json_once()) { g_jsonscan_done = 1; break; }
        struct timespec ts = {0, 200 * 1000 * 1000};
        syscall(SYS_nanosleep, &ts, 0);
    }
    return 0;
}

static void scan_keys(void)
{
    static char maps[512 * 1024];
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd < 0) return;
    size_t mn = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
        if (r <= 0) break;
        mn += (size_t)r;
        if (mn + 1 >= sizeof maps) break;
    }
    syscall(SYS_close, mfd);
    maps[mn] = 0;

    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    if (memfd < 0) return;
    unsigned char *buf = malloc(1 << 20);
    if (!buf) { syscall(SYS_close, memfd); return; }
    int saved = 0;
    unsigned long long total = 0;

    for (char *line = maps; line && *line; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        char path[512] = {0};
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %511[^\n]", &s, &e, perms, path) >= 3 &&
            perms[0] == 'r') {
            unsigned long long len = e - s;
            if (len > (512ull << 20)) len = 512ull << 20;
            if (total > (3ull << 30)) break;
            total += len;
            for (unsigned long long off = 0; off < len; off += (1 << 20) - 32) {
                size_t want = (size_t)((len - off) < ((1u << 20) - 32) ? (len - off) : ((1u << 20) - 32));
                ssize_t r = syscall(SYS_pread64, memfd, buf, want, (off_t)(s + off));
                if (r <= 0) break;
                for (ssize_t i = 0; i + 16 <= r; i++) {
                    int which = 0;
                    if (!memcmp(buf + i, g_cn_key, 16)) which = 1;
                    else if (!memcmp(buf + i, g_global_key, 16)) which = 2;
                    if (which) {
                        unsigned long long a = s + off + i;
                        unsigned char ctx[1088];
                        size_t pre = (i >= 512) ? 512 : (size_t)i;
                        ssize_t cr = syscall(SYS_pread64, memfd, ctx, 1088, (off_t)(a - pre));
                        if (cr > 0) {
                            char nm[64];
                            snprintf(nm, sizeof nm, "key%d.bin", saved);
                            save_file(nm, ctx, (size_t)cr);
                        }
                        fprintf(stderr, "scankey %s at %#llx off=%#llx pre=%zu %s\n",
                                which == 1 ? "cn" : "global", a,
                                (unsigned long long)(off + i), pre, path);
                        saved++;
                        if (saved >= 64) goto done;
                    }
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
done:
    free(buf);
    syscall(SYS_close, memfd);
    fprintf(stderr, "scankey done total=%lluMB saved=%d\n", total >> 20, saved);
}

static void scan_values(void)
{
    static char maps[512 * 1024];
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd < 0) return;
    size_t mn = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
        if (r <= 0) break;
        mn += (size_t)r;
        if (mn + 1 >= sizeof maps) break;
    }
    syscall(SYS_close, mfd);
    maps[mn] = 0;

    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    if (memfd < 0) return;

    static unsigned char const p_u32[4] = {0x43, 0x57, 0x6f, 0x57}; // value 0x576f5743
    static unsigned char const p_wowc[4] = {0x57, 0x6f, 0x57, 0x43};
    static unsigned char const p_wow0[4] = {0x57, 0x6f, 0x57, 0x00};
    static unsigned char const key_json[] = "\"platform\":";
    static unsigned char const key_secret[] = "\"secret\":[";

    unsigned char *buf = malloc(1 << 20);
    if (!buf) { syscall(SYS_close, memfd); return; }
    int json_saved = 0;
    unsigned long long total = 0;

    for (char *line = maps; line && *line; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        char path[512] = {0};
        if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %511[^\n]", &s, &e, perms, path) >= 3 &&
            perms[0] == 'r' && perms[1] == 'w') {
            unsigned long long len = e - s;
            if (len > (512ull << 20)) len = 512ull << 20;
            if (total > (3ull << 30)) break;
            total += len;
            for (unsigned long long off = 0; off < len; off += (1 << 20)) {
                size_t want = (size_t)((len - off) < (1u << 20) ? (len - off) : (1u << 20));
                ssize_t r = syscall(SYS_pread64, memfd, buf, want, (off_t)(s + off));
                if (r <= 0) break;
                for (ssize_t i = 0; i + 4 <= r; i++) {
                    if (!memcmp(buf + i, p_u32, 4)) {
                        unsigned long long a = s + off + i;
                        static int tn = 0;
                        unsigned char ctx[512];
                        ssize_t cr = syscall(SYS_pread64, memfd, ctx, sizeof ctx, (off_t)(a - 256));
                        if (cr > 0) {
                            char nm[64];
                            snprintf(nm, sizeof nm, "type%d.bin", tn);
                            save_file(nm, ctx, (size_t)cr);
                            tn++;
                        }
                        fprintf(stderr, "scanval u32=0x576f5743 at %#llx off=%#llx %s\n",
                                (unsigned long long)a, (unsigned long long)(off + i), path);
                    }
                    else if (!memcmp(buf + i, p_wowc, 4))
                        fprintf(stderr, "scanval bytes=WoWC at %#llx off=%#llx %s\n",
                                (unsigned long long)(s + off + i), (unsigned long long)(off + i), path);
                    else if (!memcmp(buf + i, p_wow0, 4))
                        fprintf(stderr, "scanval bytes=WoW0 at %#llx off=%#llx %s\n",
                                (unsigned long long)(s + off + i), (unsigned long long)(off + i), path);
                }
                for (ssize_t i = 0; i + (ssize_t)sizeof key_json <= r; i++) {
                    if (!memcmp(buf + i, key_json, sizeof key_json - 1)) {
                        char nm[64];
                        snprintf(nm, sizeof nm, "json%d.bin", json_saved);
                        size_t take = (size_t)(r - i);
                        if (take > 1024) take = 1024;
                        save_file(nm, buf + i, take);
                        fprintf(stderr, "scanval json at %#llx %s\n", (unsigned long long)(s + off + i), path);
                        json_saved++;
                    }
                }
                (void)key_secret;
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    free(buf);
    syscall(SYS_close, memfd);
    fprintf(stderr, "scanval done total=%lluMB json=%d\n", total >> 20, json_saved);
}

// Continuously look for the global build key on the game's thread stacks and
// replace it with the CN key.  The client fills a 16-byte stack slot with the
// per-build key just before computing the world-auth digest; rewriting that
// slot makes the client produce the CN proof natively (no send hook needed).
static void *stackkey_thread(void *arg)
{
    (void)arg;
    int memfd = raw_open("/proc/self/mem", O_RDWR, 0);
    if (memfd < 0) return NULL;
    unsigned char *maps = malloc(1 << 20);
    unsigned char *buf = malloc(1 << 20);
    if (!maps || !buf) return NULL;
    unsigned long passes = 0, total_hits = 0;
    while (!g_stackkey_stop) {
        int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
        if (mfd < 0) break;
        size_t mn = 0;
        for (;;) {
            ssize_t r = syscall(SYS_read, mfd, maps + mn, (1 << 20) - mn - 1);
            if (r <= 0) break;
            mn += (size_t)r;
            if (mn + 1 >= (1 << 20)) break;
        }
        syscall(SYS_close, mfd);
        maps[mn] = 0;
        for (char *line = maps; line && *line; ) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = 0;
            unsigned long long s = 0, e = 0;
            char perms[8] = {0};
            char path[256] = {0};
            if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %255[^\n]", &s, &e, perms, path) >= 3 &&
                perms[0] == 'r' && perms[1] == 'w' && path[0] == 0) {
                unsigned long long len = e - s;
                // Thread stacks are anonymous ~1 MiB mappings.  Keep the scan
                // narrow so a pass finishes quickly.
                if (len >= 0x40000 && len <= 0x800000) {
                    for (unsigned long long off = 0; off < len; off += (1 << 20) - 32) {
                        size_t want = (size_t)((len - off) < ((1u << 20) - 32) ? (len - off) : ((1u << 20) - 32));
                        ssize_t r = syscall(SYS_pread64, memfd, buf, want, (off_t)(s + off));
                        if (r <= 0) break;
                        for (ssize_t i = 0; i + 16 <= r; i++) {
                            if (memcmp(buf + i, g_global_key, 16) == 0) {
                                ssize_t w = syscall(SYS_pwrite64, memfd, g_cn_key, 16, (off_t)(s + off + i));
                                if (w == 16) {
                                    g_stackkey_patched++;
                                    if (total_hits < 8)
                                        fprintf(stderr, "stackkey: patch %#llx\n",
                                                (unsigned long long)(s + off + i));
                                    total_hits++;
                                }
                            }
                        }
                    }
                }
            }
            if (!nl) break;
            line = nl + 1;
        }
        passes++;
    }
    syscall(SYS_close, memfd);
    fprintf(stderr, "stackkey: done passes=%lu patched=%lu\n", passes, g_stackkey_patched);
    return NULL;
}

static void start_stackkey(void)
{
    static int started = 0;
    if (started || !g_stackkey) return;
    started = 1;
    pthread_t th;
    pthread_create(&th, NULL, stackkey_thread, NULL);
    pthread_detach(th);
}

static void patch_buildkey(void)
{    static char maps[512 * 1024];
    int mfd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (mfd < 0) return;
    size_t mn = 0;
    for (;;) {
        ssize_t r = syscall(SYS_read, mfd, maps + mn, sizeof maps - mn - 1);
        if (r <= 0) break;
        mn += (size_t)r;
        if (mn + 1 >= sizeof maps) break;
    }
    syscall(SYS_close, mfd);
    maps[mn] = 0;

    int memfd = raw_open("/proc/self/mem", O_RDWR, 0);
    if (memfd < 0) return;
    static unsigned char page[4096 + 32];
    int count = 0;
    for (char *line = maps; line && *line; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) == 3 &&
            perms[0] == 'r' && perms[1] == 'w') {
            unsigned long long len = e - s;
            for (unsigned long long off = 0; off < len; off += 4096) {
                size_t scan = (size_t)((len - off) < 4096 ? (len - off) : 4096);
                size_t want = scan + 16;
                if (want > sizeof page) want = sizeof page;
                ssize_t r = syscall(SYS_pread64, memfd, page, want, (off_t)(s + off));
                if (r <= 0) break;
                for (ssize_t i = 0; i + 16 <= r && i < (ssize_t)scan; i++) {
                    if (memcmp(page + i, g_global_key, 16) == 0) {
                        syscall(SYS_pwrite64, memfd, g_cn_key, 16, (off_t)(s + off + i));
                        count++;
                    }
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    syscall(SYS_close, memfd);
    fprintf(stderr, "patchkey: %d occurrence(s)\n", count);
}

// Busy-wait, ignoring signal interruptions.  Used to let the sampler thread
// start firing before returning the challenge to the client, otherwise the
// client can compute the whole proof before the first signal arrives.
static void spin_us(unsigned long us)
{
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &b);
        long long d = (long long)(b.tv_sec - a.tv_sec) * 1000000000LL +
                      (long long)(b.tv_nsec - a.tv_nsec);
        if (d >= (long long)us * 1000LL) break;
    }
}

static ssize_t note_recv(int fd, void *buf, size_t len, size_t cap, int dir)
{
    if (g_modfirst && !g_mod_dumped) {
        g_mod_dumped = 1;
        dump_memory("mod");
    }
    if (g_recvlog && fd == g_auth_fd && len >= 8 && g_recv_count < 64) {
        char nm[64];
        snprintf(nm, sizeof nm, "recv%d.bin", g_recv_count);
        save_file(nm, buf, len);
        unsigned char const *b = (unsigned char const *)buf;
        fprintf(stderr, "recv %d fd %d len %zu first %02x %02x %02x %02x %02x %02x %02x %02x\n",
                g_recv_count, fd, len, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
        g_recv_count++;
    }
    if (g_recvlog && fd == g_auth_fd && len >= 20) {
        // TCP may coalesce or split frames; look for an auth response anywhere.
        unsigned char const *b = (unsigned char const *)buf;
        for (size_t off = 0; off + 20 <= len; ++off) {
            if (u32at(b + off) == (unsigned)(len - off - 16) &&
                u16at(b + off + 16) == 0 && u16at(b + off + 18) == 0x47) {
                save_file("authresp_scan.bin", b + off, len - off > 512 ? 512 : len - off);
                fprintf(stderr, "recv response at offset %zu\n", off);
                break;
            }
        }
    }
    if (!buf || len < 20) return (ssize_t)len;
    if (is_challenge(buf, len) && !g_check_done) {
        g_check_done = 1;
        if (len >= 20 + 64) {
            memcpy(g_sc, (unsigned char *)buf + 20 + 32, 32);   // real serverChallenge
            g_have_sc = 1;
        }
        fprintf(stderr, "tid chal %d rsp %#llx cap %zu len %zu\n", (int)syscall(SYS_gettid), (unsigned long long)(uintptr_t)&buf, cap, len);
        if (g_patchkey) patch_buildkey();
        start_poll();
        start_sig();
        // Let the sampler thread parse maps and begin delivering signals
        // before the client is allowed to compute the proof.
        if (g_sig_all) spin_us(20000);
        if (g_stack) dump_stack("chal");
        {
            void (*rng_fill_now)(void) =
                (void (*)(void))dlsym(RTLD_DEFAULT, "rng_fill_now");
            if (rng_fill_now) rng_fill_now();
        }
        if (g_patch_chal) {
            // Keep the server's original challenge, then give the client a
            // chosen P-384 x at payload[off..off+48) and a chosen tail byte.
            save_file("challenge_orig.bin", buf, len > 512 ? 512 : len);
            if (g_patch_seed)
                memcpy((unsigned char *)buf + 20, g_seed16, 16);
            memcpy((unsigned char *)buf + 20 + g_chal_off, g_chal, 48);
            ((unsigned char *)buf)[20 + 64] = g_chal_tail;
        }
        save_file("challenge.bin", buf, len > 512 ? 512 : len);
        if (g_have_chal2 && cap >= 170) {
            // Append challenge frames in the same read so the client computes
            // several proofs with the same per-session state.
            unsigned char *p = (unsigned char *)buf;
            int n = g_chaln > 1 ? g_chaln : 2;
            int maxn = (int)((cap - 85) / 85) + 1;
            if (n > maxn) n = maxn;
            if (n > 256) n = 256;
            for (int k = 1; k < n; k++) {
                unsigned char *q = p + k * 85;
                memset(q, 0, 85);
                uint32_t sz = 85 - 16;
                memcpy(q, &sz, 4);
                q[18] = 0x4e;
                if (g_patch_seed)
                    memcpy(q + 20, g_seed16, 16);
                else
                    memset(q + 20, 0, 16);
                memcpy(q + 20 + 16, g_chal2, 48);
                q[20 + 16] ^= (unsigned char)k;
                q[20 + 64] = 1;
            }
            save_file("challenge2.bin", p + 85, 85);
            return (ssize_t)(85 * n);
        }
    } else if (is_response(buf, len)) {
        save_file("authresp.bin", buf, len > 512 ? 512 : len);
    }
    return (ssize_t)len;
}

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, unsigned char *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble((unsigned char)s[i * 2]);
        int lo = hex_nibble((unsigned char)s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return s[n * 2] == 0 || s[n * 2] == ' ' || s[n * 2] == '\t' ||
           s[n * 2] == '\r' || s[n * 2] == '\n';
}

static char *trim(char *s)
{
    while (*s == ' ' || *s == '\t') s++;
    char *e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
        *--e = 0;
    return s;
}

static void add_sig_range(unsigned long long lo, unsigned long long hi)
{
    if (g_sig_nranges < 32 && hi > lo) {
        g_sig_ranges[g_sig_nranges][0] = lo;
        g_sig_ranges[g_sig_nranges][1] = hi;
        g_sig_nranges++;
    }
}

static void parse_sig_ranges(const char *s)
{
    while (s && *s) {
        while (*s == ',' || *s == ' ' || *s == '\t') s++;
        if (!*s) break;
        char *end = NULL;
        unsigned long long lo = strtoull(s, &end, 0);
        if (end == s || *end != '-') break;
        s = end + 1;
        unsigned long long hi = strtoull(s, &end, 0);
        if (end == s) break;
        add_sig_range(lo, hi);
        s = end;
    }
}

static int load_config_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[1024];
    int loaded = 0;
    while (fgets(line, sizeof line, f)) {
        char *p = trim(line);
        if (!*p || *p == '#' || *p == ';') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = 0;
        char *key = trim(p);
        char *value = trim(eq + 1);
        if (!strcmp(key, "build")) {
            snprintf(g_build, sizeof g_build, "%s", value);
            loaded = 1;
        } else if (!strcmp(key, "global_key")) {
            if (parse_hex(value, g_global_key, 16)) { g_have_global_key = 1; loaded = 1; }
            else fprintf(stderr, "authdump: bad global_key in %s\n", path);
        } else if (!strcmp(key, "cn_key")) {
            if (parse_hex(value, g_cn_key, 16)) { g_have_cn_key = 1; loaded = 1; }
            else fprintf(stderr, "authdump: bad cn_key in %s\n", path);
        } else if (!strcmp(key, "auth_check_seed")) {
            if (parse_hex(value, g_auth_check_seed, 32)) { g_have_auth_check_seed = 1; loaded = 1; }
            else fprintf(stderr, "authdump: bad auth_check_seed in %s\n", path);
        } else if (!strcmp(key, "sig_ranges")) {
            parse_sig_ranges(value);
            loaded = 1;
        }
    }
    fclose(f);
    if (loaded)
        fprintf(stderr, "authdump: config %s build=%s global=%d cn=%d seed=%d\n",
                path, g_build, g_have_global_key, g_have_cn_key, g_have_auth_check_seed);
    return loaded;
}

static void load_config(void)
{
    const char *cfg = getenv("AUTHD_CONFIG");
    char path[1024];
    if (cfg && *cfg) {
        if (cfg[0] == '/' || (cfg[0] && cfg[1] == ':')) {
            if (!load_config_file(cfg))
                fprintf(stderr, "authdump: could not load config %s\n", cfg);
            return;
        }
        if (load_config_file(cfg)) return;
        snprintf(path, sizeof path, "%s/%s", g_out, cfg);
        if (load_config_file(path)) return;
        snprintf(path, sizeof path, "tools/%s", cfg);
        if (load_config_file(path)) return;
        fprintf(stderr, "authdump: could not load config %s\n", cfg);
        return;
    }
    const char *ver = getenv("AUTHD_VERSION");
    if (!ver || !*ver) return;
    snprintf(path, sizeof path, "%s/authdump-%s.cfg", g_out, ver);
    if (load_config_file(path)) return;
    snprintf(path, sizeof path, "authdump-%s.cfg", ver);
    if (load_config_file(path)) return;
    snprintf(path, sizeof path, "tools/authdump-%s.cfg", ver);
    if (load_config_file(path)) return;
    fprintf(stderr, "authdump: no config for version %s (tried %s)\n", ver, path);
}

__attribute__((constructor))
static void init(void)
{
    const char *p = getenv("AUTHD_OUT");
    if (p && *p) snprintf(g_out, sizeof g_out, "%s", p);
    // Default 71263 crypto ranges; a config sig_ranges= line adds/overrides.
    add_sig_range(0x216777cULL, 0x2167cb0ULL);
    add_sig_range(0x42e8c10ULL, 0x42e9d00ULL);
    add_sig_range(0x3a67000ULL, 0x3a69000ULL);
    const char *sgr = getenv("AUTHD_SIG_RANGES");
    if (sgr) parse_sig_ranges(sgr);
    load_config();
    if (g_sig_nranges)
        fprintf(stderr, "authdump: sig ranges=%d\n", g_sig_nranges);
    const char *mm = getenv("AUTHD_MEM");
    if (mm) g_mem = atoi(mm);
    const char *st = getenv("AUTHD_STACK");
    if (st) g_stack = atoi(st);
    const char *ex = getenv("AUTHD_EXEC");
    if (ex) g_exec = atoi(ex);
    const char *mo = getenv("AUTHD_MODONLY");
    if (mo) g_modonly = atoi(mo);
    const char *ma = getenv("AUTHD_MODALL");
    if (ma) g_modall = atoi(ma);
    const char *rl = getenv("AUTHD_RECVLOG");
    if (rl) g_recvlog = atoi(rl);
    const char *sv = getenv("AUTHD_SCANVALS");
    if (sv) g_scanvals = atoi(sv);
    const char *zd = getenv("AUTHD_ZERODIGEST");
    if (zd) g_zerodigest = atoi(zd);
    const char *rg = getenv("AUTHD_REWRITE_GLOBAL");
    if (rg && *rg) g_rewrite_global = atoi(rg);
    const char *dv = getenv("AUTHD_DOSVAL");
    if (dv && *dv) { g_dosval = strtoull(dv, 0, 0); g_dosval_set = 1; }
    const char *sk = getenv("AUTHD_SCANKEYS");
    if (sk) g_scankeys = atoi(sk);
    const char *js = getenv("AUTHD_JSONSCAN");
    if (js) g_jsonscan = atoi(js);
    const char *sm = getenv("AUTHD_STACKMEM");
    if (sm) g_stackdump = atoi(sm);
    const char *sr = getenv("AUTHD_SMALLRW");
    if (sr) g_smallrw = atoi(sr);
    const char *po = getenv("AUTHD_POLL");
    if (po) g_poll = atoi(po);
    const char *sg = getenv("AUTHD_SIG");
    if (sg) g_sig_on = atoi(sg);
    const char *sa2 = getenv("AUTHD_SIGALL");
    if (sa2) g_sig_all = atoi(sa2);
    const char *sn = getenv("AUTHD_SIG_NOW");
    if (sn) g_sig_now = atoi(sn);
    const char *sb = getenv("AUTHD_SIGBUDGET");
    if (sb) g_sig_budget = atoi(sb);
    // AUTHD_SIGFAST=0 writes a full sigstack_<n>.bin per sample (64-byte
    // header + stack page + register-pointed buffers + XMM).  The fast path
    // appends only rip/rsp/one page to sigstream.bin.  Use the full dumps when
    // recovering a key: the sample that contains the build key is easier to
    // inspect and to reproduce.
    const char *sf = getenv("AUTHD_SIGFAST");
    if (sf) g_sig_fast = atoi(sf);
    const char *ss = getenv("AUTHD_SIGSTOP");
    if (ss) g_sig_stop_send = atoi(ss);
    const char *stg = getenv("AUTHD_SIG_TARGET");
    if (stg) g_sig_target = atoi(stg);
    const char *mf = getenv("AUTHD_MODFIRST");
    if (mf) g_modfirst = atoi(mf);
    const char *uu = getenv("AUTHD_U64");
    if (uu) g_patch = atoi(uu);
    const char *z48 = getenv("AUTHD_ZERO48");
    if (z48) g_zero48 = atoi(z48);
    const char *os = getenv("AUTHD_SEEDOUT");
    if (os) {
        int ok4 = 1;
        for (int i = 0; i < 8; i++) {
            int hi = os[i * 2], lo = os[i * 2 + 1];
            if (!hi || !lo) { ok4 = 0; break; }
            int hv = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
            int lv = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
            g_out_seed[i] = (unsigned char)((hv << 4) | lv);
        }
        g_patch_out_seed = ok4;
    }
    const char *ch = getenv("AUTHD_CHAL");
    if (ch) {
        // 96 hex chars, little-endian 48-byte P-384 x coordinate.
        int ok = 1;
        for (int i = 0; i < 48; i++) {
            int hi = ch[i * 2], lo = ch[i * 2 + 1];
            if (!hi || !lo) { ok = 0; break; }
            int hv = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
            int lv = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
            g_chal[i] = (unsigned char)((hv << 4) | lv);
        }
        g_patch_chal = ok;
        const char *co = getenv("AUTHD_CHALOFF");
        if (co) g_chal_off = atoi(co);
        const char *ct = getenv("AUTHD_CHALTAIL");
        if (ct) g_chal_tail = (unsigned char)strtoul(ct, NULL, 16);
        const char *sd = getenv("AUTHD_SEED16");
        if (sd) {
            int ok2 = 1;
            for (int i = 0; i < 16; i++) {
                int hi = sd[i * 2], lo = sd[i * 2 + 1];
                if (!hi || !lo) { ok2 = 0; break; }
                int hv = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
                int lv = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
                g_seed16[i] = (unsigned char)((hv << 4) | lv);
            }
            g_patch_seed = ok2;
        }
        const char *c2 = getenv("AUTHD_CHAL2");
        if (c2) {
            int ok3 = 1;
            for (int i = 0; i < 48; i++) {
                int hi = c2[i * 2], lo = c2[i * 2 + 1];
                if (!hi || !lo) { ok3 = 0; break; }
                int hv = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
                int lv = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
                g_chal2[i] = (unsigned char)((hv << 4) | lv);
            }
            g_have_chal2 = ok3;
        }
        const char *cn = getenv("AUTHD_CHALN");
        if (cn) g_chaln = atoi(cn);
        const char *pk = getenv("AUTHD_PATCHKEY");
        if (pk) g_patchkey = atoi(pk);
        const char *sk2 = getenv("AUTHD_STACKKEY");
        if (sk2) g_stackkey = atoi(sk2);
        const char *ps = getenv("AUTHD_PATCHSTACK");
        if (ps) g_patchstack = atoi(ps);
    }
    {
        const char *c2 = getenv("AUTHD_CHAL2");
        if (c2) {
            int ok3 = 1;
            for (int i = 0; i < 48; i++) {
                int hi = c2[i * 2], lo = c2[i * 2 + 1];
                if (!hi || !lo) { ok3 = 0; break; }
                int hv = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
                int lv = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
                g_chal2[i] = (unsigned char)((hv << 4) | lv);
            }
            g_have_chal2 = ok3;
        }
        const char *cn = getenv("AUTHD_CHALN");
        if (cn) g_chaln = atoi(cn);
        const char *pk = getenv("AUTHD_PATCHKEY");
        if (pk) g_patchkey = atoi(pk);
        const char *sk2 = getenv("AUTHD_STACKKEY");
        if (sk2) g_stackkey = atoi(sk2);
        if (g_jsonscan) {
        pthread_t th;
        if (pthread_create(&th, 0, jsonscan_thread, 0) == 0)
            pthread_detach(th);
    }
    const char *rw = getenv("AUTHD_REWRITE_DIGEST");
        if (rw) g_rewrite_digest = atoi(rw);
    const char *kd = getenv("AUTHD_KEEP_DIGEST");
        if (kd) g_keep_digest = atoi(kd);
    }
    syscall(SYS_mkdirat, AT_FDCWD, g_out, 0755);
    if (g_sig_now) start_sig();
    start_stackkey();

    r_send = dlsym(RTLD_NEXT, "send");
    r_sendto = dlsym(RTLD_NEXT, "sendto");
    r_sendmsg = dlsym(RTLD_NEXT, "sendmsg");
    r_write = dlsym(RTLD_NEXT, "write");
    r_writev = dlsym(RTLD_NEXT, "writev");
    r_recv = dlsym(RTLD_NEXT, "recv");
    r_recvfrom = dlsym(RTLD_NEXT, "recvfrom");
    r_recvmsg = dlsym(RTLD_NEXT, "recvmsg");
    r_read = dlsym(RTLD_NEXT, "read");
}

static void note_sendlog(int fd, const void *buf, size_t len)
{
    if (!g_recvlog || g_auth_fd < 0 || fd != g_auth_fd || len < 8) return;
    if (g_send_count >= 64) return;
    char nm[64];
    snprintf(nm, sizeof nm, "send%d.bin", g_send_count);
    save_file(nm, buf, len);
    unsigned char const *b = (unsigned char const *)buf;
    fprintf(stderr, "send %d fd %d len %zu first %02x %02x %02x %02x %02x %02x %02x %02x\n",
            g_send_count, fd, len, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
    g_send_count++;
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    if (!busy && is_sock(fd) && is_auth(buf, len)) {
        busy = 1;
        g_via = "send";
        ssize_t r = do_send(fd, buf, len, flags, r_send);
        busy = 0;
        return r;
    }
    note_sendlog(fd, buf, len);
    return r_send(fd, buf, len, flags);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *addr, socklen_t alen)
{
    if (!busy && is_sock(fd) && is_auth(buf, len)) {
        busy = 1;
        g_via = "sendto";
        ssize_t r = do_send(fd, buf, len, flags, r_send);
        busy = 0;
        return r;
    }
    note_sendlog(fd, buf, len);
    return r_sendto(fd, buf, len, flags, addr, alen);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!busy && is_sock(fd) && msg->msg_iovlen == 1 &&
        is_auth(msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len)) {
        busy = 1;
        g_via = "sendmsg";
        ssize_t r = do_send(fd, msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len, flags, r_send);
        busy = 0;
        return r;
    }
    if (msg->msg_iovlen >= 1)
        note_sendlog(fd, msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len);
    return r_sendmsg(fd, msg, flags);
}

ssize_t write(int fd, const void *buf, size_t len)
{
    if (!busy && is_sock(fd) && is_auth(buf, len)) {
        busy = 1;
        g_via = "write";
        ssize_t r = do_send(fd, buf, len, 0, r_send);
        busy = 0;
        return r;
    }
    note_sendlog(fd, buf, len);
    return r_write(fd, buf, len);
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    ssize_t r = r_recv(fd, buf, len, flags);
    if (r > 0 && !busy) { busy = 1; ssize_t n = note_recv(fd, buf, (size_t)r, len, 2); busy = 0; if (n > 0) r = n; }
    return r;
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
                 struct sockaddr *addr, socklen_t *alen)
{
    ssize_t r = r_recvfrom(fd, buf, len, flags, addr, alen);
    if (r > 0 && !busy) { busy = 1; ssize_t n = note_recv(fd, buf, (size_t)r, len, 2); busy = 0; if (n > 0) r = n; }
    return r;
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
    ssize_t r = r_recvmsg(fd, msg, flags);
    if (r > 0 && !busy && msg->msg_iovlen >= 1) {
        busy = 1;
        ssize_t n = note_recv(fd, msg->msg_iov[0].iov_base, (size_t)r, msg->msg_iov[0].iov_len, 2);
        busy = 0;
        if (n > 0) r = n;
    }
    return r;
}

ssize_t read(int fd, void *buf, size_t len)
{
    ssize_t r = r_read(fd, buf, len);
    if (r > 0 && !busy && is_sock(fd)) {
        busy = 1;
        ssize_t n = note_recv(fd, buf, (size_t)r, len, 2);
        busy = 0;
        if (n > 0) r = n;
    }
    return r;
}
