// imgdump - LD_PRELOAD helper: after a delay, dump every mapping of the
// game's memfd image (r-xp code, rw-s data/BSS, r--p pdata) from
// /proc/self/mem.  Used to inspect the unpacked image without logging in.
#define _GNU_SOURCE
#include <pthread.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/stat.h>

static char g_out[400] = "/tmp/opencode/imgdump";
static int g_delay = 12;

static int raw_open(const char *p, int f, int m) {
    return (int)syscall(SYS_openat, AT_FDCWD, p, f, m);
}
static int out_open(const char *name, int f) {
    char p[512]; snprintf(p, sizeof p, "%s/%s", g_out, name);
    return raw_open(p, f, 0644);
}
static void raw_write_all(int fd, const void *b, size_t n) {
    const char *p = b;
    while (n) { ssize_t w = syscall(SYS_write, fd, p, n); if (w <= 0) break; p += w; n -= (size_t)w; }
}
static void save_file(const char *name, const void *b, size_t n) {
    int fd = out_open(name, O_WRONLY | O_CREAT | O_TRUNC);
    if (fd < 0) return;
    raw_write_all(fd, b, n);
    syscall(SYS_close, fd);
}
static void dump_maps(const char *name) {
    int fd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return;
    static char buf[1 << 20]; size_t n = 0;
    for (;;) { ssize_t r = syscall(SYS_read, fd, buf + n, sizeof buf - n - 1); if (r <= 0) break; n += (size_t)r; if (n + 1 >= sizeof buf) break; }
    syscall(SYS_close, fd); buf[n] = 0;
    save_file(name, buf, n);
}

struct reg { unsigned long long a, b, ino; char perm[8]; char path[256]; };

static int parse_maps(struct reg *out, int max) {
    int fd = raw_open("/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    static char maps[1 << 20]; size_t mn = 0;
    for (;;) { ssize_t r = syscall(SYS_read, fd, maps + mn, sizeof maps - mn - 1); if (r <= 0) break; mn += (size_t)r; if (mn + 1 >= sizeof maps) break; }
    syscall(SYS_close, fd); maps[mn] = 0;
    int n = 0; char *line = maps;
    while (line && *line && n < max) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        struct reg r; memset(&r, 0, sizeof r);
        int got = sscanf(line, "%llx-%llx %7s %*s %*s %llu %255[^\n]",
                         &r.a, &r.b, r.perm, &r.ino, r.path);
        if (got >= 4) out[n++] = r;
        if (!nl) break; line = nl + 1;
    }
    return n;
}

static int dump_image(void) {
    static struct reg regs[4096];
    int n = parse_maps(regs, 4096);
    if (n <= 0) return 0;
    unsigned long long inode = 0;
    for (int i = 0; i < n; ++i) {
        if (regs[i].perm[2] == 'x' && regs[i].b - regs[i].a > (8ull << 20) &&
            strstr(regs[i].path, "memfd")) { inode = regs[i].ino; break; }
    }
    if (!inode) return 0;

    int memfd = raw_open("/proc/self/mem", O_RDONLY, 0);
    int outfd = out_open("img.bin", O_WRONLY | O_CREAT | O_TRUNC);
    if (memfd < 0 || outfd < 0) {
        if (memfd >= 0) syscall(SYS_close, memfd);
        if (outfd >= 0) syscall(SYS_close, outfd);
        return 0;
    }
    int wrote = 0;
    static unsigned char buf[1 << 20];
    for (int i = 0; i < n; ++i) {
        if (regs[i].ino != inode || regs[i].b <= regs[i].a) continue;
        uint64_t h[3] = { regs[i].a, regs[i].b - regs[i].a, (uint64_t)strlen(regs[i].path) };
        raw_write_all(outfd, h, sizeof h);
        raw_write_all(outfd, regs[i].path, (size_t)h[2]);
        unsigned long long len = regs[i].b - regs[i].a;
        for (unsigned long long off = 0; off < len; ) {
            size_t want = (size_t)((len - off) < sizeof buf ? (len - off) : sizeof buf);
            ssize_t r = syscall(SYS_pread64, memfd, buf, want, (off_t)(regs[i].a + off));
            if (r <= 0) break;
            raw_write_all(outfd, buf, (size_t)r); off += (unsigned long long)r;
        }
        wrote = 1;
    }
    syscall(SYS_close, memfd);
    syscall(SYS_close, outfd);
    return wrote;
}

static void *worker(void *arg) {
    (void)arg;
    sleep((unsigned)g_delay);
    dump_maps("before.txt");
    for (int i = 0; i < 120; ++i) {
        if (dump_image()) break;
        sleep(1);
    }
    dump_maps("after.txt");
    return NULL;
}

__attribute__((constructor))
static void init(void) {
    const char *p = getenv("IMGDUMP_OUT"); if (p && *p) snprintf(g_out, sizeof g_out, "%s", p);
    const char *d = getenv("IMGDUMP_DELAY"); if (d) g_delay = atoi(d);
    syscall(SYS_mkdirat, AT_FDCWD, g_out, 0755);
    pthread_t t;
    if (pthread_create(&t, NULL, worker, NULL) == 0) pthread_detach(t);
}
