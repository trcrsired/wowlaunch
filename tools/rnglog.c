// rnglog - LD_PRELOAD probe for Wine RNG calls (BCryptGenRandom -> ntdll rand_bytes).
//
// Hooks getrandom(2)/getentropy(3) and, for every call, logs:
//   * the returned bytes (hex, up to 64)
//   * the return addresses found on the calling thread's stack that fall inside
//     the largest executable mapping (the game image / memfd), as RVAs.
//
// This lets us match a captured client seed to the exact getrandom() call that
// produced it and recover the caller's code address, without touching the game
// image or the debug registers (both of which the anti-tamper runtime blocks).
//
// Build:
//   gcc -shared -fPIC -O2 -o rnglog.so rnglog.c -ldl
// Use:
//   RNGL_OUT=/tmp/rngrun LD_PRELOAD=$PWD/rnglog.so wine ./wowlaunch.exe ...
//
// Env:
//   RNGL_OUT  output directory (default /tmp/rnglog)
//   RNGL_MAX  stop logging after this many calls (default 2000000)

#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

#ifndef SYS_getrandom
#define SYS_getrandom 318
#endif

extern long syscall(long, ...);

static ssize_t (*real_getrandom)(void *, size_t, unsigned);
static int (*real_getentropy)(void *, size_t);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static __thread int busy;
static long counter;
static int logfd = -1;
static char outdir[256] = "/tmp/rnglog";
static long maxcalls = 2000000;
static unsigned char fillpat[256];
static int filllen = 0;
static volatile int fill_active = 0;
static int stream_on = 0;
static uint64_t smstate = 0;

// Called by another preloaded probe (authdump) when the world challenge is in.
void rng_fill_now(void) { fill_active = 1; }

static uint64_t sm_next(void)
{
    uint64_t z = (smstate += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void stream_fill(unsigned char *buf, size_t n)
{
    static uint64_t word;
    static int have;
    for (size_t i = 0; i < n; i++) {
        if (!have) { word = sm_next(); have = 8; }
        buf[i] = (unsigned char)(word >> 56);
        word <<= 8;
        have--;
    }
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

static void ensure_open(void)
{
    if (logfd >= 0) return;
    char path[320];
    int n = snprintf(path, sizeof path, "%s/rng.log", outdir);
    syscall(SYS_mkdirat, AT_FDCWD, outdir, 0755);
    logfd = (int)syscall(SYS_openat, AT_FDCWD, path,
                         O_WRONLY | O_CREAT | O_APPEND, 0644);
}

// Parse /proc/self/maps once.  Find:
//   * the largest executable mapping      -> game image (base/size)
//   * the writable mapping containing sp  -> stack bounds (scan limit)
static void probe_maps(uint64_t sp, uint64_t *base, uint64_t *size,
                       uint64_t *slo, uint64_t *shi)
{
    *base = 0; *size = 0; *slo = 0; *shi = 0;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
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

    char *line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        int got = sscanf(line, "%llx-%llx %7s", &s, &e, perms);
        if (got == 3 && e > s) {
            unsigned long long sz = e - s;
            if (perms[2] == 'x' && sz > *size && sz >= (16ull << 20)) {
                *size = sz;
                *base = s;
            }
            if (sp >= s && sp < e && perms[1] == 'w') {
                *slo = s;
                *shi = e;
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
}

static void log_call(const char *fn, const void *buf, size_t len, ssize_t ret,
                     unsigned flags)
{
    int myslot = !busy;
    if (!myslot) return;
    busy = 1;

    if (++counter > maxcalls) { busy = 0; return; }
    ensure_open();
    if (logfd < 0) { busy = 0; return; }

    uint64_t sp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(sp));
    uint64_t base = 0, size = 0, slo = 0, shi = 0;
    probe_maps(sp, &base, &size, &slo, &shi);

    char line[8192];
    int off = snprintf(line, sizeof line, "i=%ld tid=%ld fn=%s len=%zu flags=%u ret=%zd data=",
                       counter, (long)syscall(SYS_gettid), fn, len, flags, ret);
    ssize_t produced = (ret > 0) ? ret : (fn[3] == 'e' && ret == 0 ? (ssize_t)len : 0);
    if (produced > 0) {
        size_t show = (size_t)produced < 64 ? (size_t)produced : 64;
        for (size_t i = 0; i < show && off < (int)sizeof line - 3; i++)
            off += snprintf(line + off, sizeof line - (size_t)off, "%02x",
                            ((const unsigned char *)buf)[i]);
    } else {
        off += snprintf(line + off, sizeof line - (size_t)off, "-");
    }
    off += snprintf(line + off, sizeof line - (size_t)off, " rva=");

    if (base && shi > sp && ret >= 0) {
        const uint64_t *p = (const uint64_t *)(sp & ~7ull);
        size_t maxw = (size_t)((shi - (uintptr_t)p) / 8);
        if (maxw > 4096) maxw = 4096;
        int written = 0;
        for (size_t i = 0; i < maxw && off < (int)sizeof line - 32; i++) {
            uint64_t v = p[i];
            if (v >= base && v < base + size) {
                off += snprintf(line + off, sizeof line - (size_t)off,
                                "%s%llx", written ? "," : "",
                                (unsigned long long)(v - base));
                written++;
            }
        }
        if (!written) off += snprintf(line + off, sizeof line - (size_t)off, "-");
    } else {
        off += snprintf(line + off, sizeof line - (size_t)off, "-");
    }
    off += snprintf(line + off, sizeof line - (size_t)off, "\n");
    raw_write_all(logfd, line, (size_t)off);
    busy = 0;
}

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags)
{
    if (!real_getrandom) return (ssize_t)syscall(SYS_getrandom, buf, buflen, flags);
    ssize_t r = real_getrandom(buf, buflen, flags);
    if (stream_on && r > 0)
        stream_fill((unsigned char *)buf, (size_t)r);
    else if (filllen && fill_active && r > 0)
        for (ssize_t i = 0; i < r; i++)
            ((unsigned char *)buf)[i] = fillpat[(size_t)i % (size_t)filllen];
    log_call("getrandom", buf, buflen, r, flags);
    return r;
}

int getentropy(void *buf, size_t len)
{
    if (!real_getentropy) return -1;
    int r = real_getentropy(buf, len);
    if (stream_on && r == 0)
        stream_fill((unsigned char *)buf, len);
    else if (filllen && fill_active && r == 0)
        for (size_t i = 0; i < len; i++)
            ((unsigned char *)buf)[i] = fillpat[i % (size_t)filllen];
    log_call("getentropy", buf, len, r, 0);
    return r;
}

int connect(int fd, const struct sockaddr *addr, socklen_t alen)
{
    if (!real_connect) real_connect = dlsym(RTLD_NEXT, "connect");
    int r = real_connect(fd, addr, alen);
    if (r == 0 && addr && filllen) {
        unsigned port = 0;
        if (addr->sa_family == AF_INET)
            port = ntohs(((const struct sockaddr_in *)addr)->sin_port);
        else if (addr->sa_family == AF_INET6)
            port = ntohs(((const struct sockaddr_in6 *)addr)->sin6_port);
        if (port == 3724) fill_active = 1;
    }
    return r;
}

__attribute__((constructor))
static void init(void)
{
    real_getrandom = dlsym(RTLD_NEXT, "getrandom");
    real_getentropy = dlsym(RTLD_NEXT, "getentropy");
    real_connect = dlsym(RTLD_NEXT, "connect");
    const char *o = getenv("RNGL_OUT");
    if (o && *o) snprintf(outdir, sizeof outdir, "%s", o);
    const char *m = getenv("RNGL_MAX");
    if (m && *m) maxcalls = atol(m);
    const char *f = getenv("RNGL_FILL");
    if (f) {        while (filllen < (int)sizeof fillpat && f[2 * filllen] && f[2 * filllen + 1]) {
            int hi = f[2 * filllen], lo = f[2 * filllen + 1];
            int hv = hi <= '9' ? hi - '0' : (hi | 32) - 'a' + 10;
            int lv = lo <= '9' ? lo - '0' : (lo | 32) - 'a' + 10;
            fillpat[filllen++] = (unsigned char)((hv << 4) | lv);
        }
    }
    const char *sm = getenv("RNGL_STREAM");
    if (sm && *sm) {
        smstate = strtoull(sm, NULL, 16);
        stream_on = 1;
    }
}
