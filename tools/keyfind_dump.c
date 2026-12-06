// keyfind_dump - scan the authdump record file for the 16-byte build key.
//
// Record format: u64 start, u64 len, u64 pathlen, path[pathlen], data[len].
// Scans data at offsets where (start + o) % 8 == 0.
//
// Build: gcc -O3 -pthread -o keyfind_dump keyfind_dump.c -lcrypto
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>

static unsigned char KeyData[64], msg[96], want[24];
static volatile int found;
static unsigned char **bodies;
static uint64_t *starts;
static size_t *lens;
static size_t nrec;

static void hex2bin(const char *h, unsigned char *o, size_t n) {
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2*i, "%2x", &v); o[i] = (unsigned char)v; }
}

struct job { size_t lo, hi; };

static void *worker(void *arg) {
    struct job *j = arg;
    unsigned char buf[80], dk[64], digest[64];
    for (size_t r = j->lo; r < j->hi && !found; r++) {
        unsigned char *b = bodies[r]; size_t len = lens[r]; uint64_t st = starts[r];
        size_t o = (8 - (st & 7)) & 7;
        for (; o + 16 <= len; o += 1) {
            memcpy(buf, KeyData, 64); memcpy(buf + 64, b + o, 16);
            SHA512(buf, 80, dk);
            unsigned int dl = 0;
            HMAC(EVP_sha512(), dk, 64, msg, 96, digest, &dl);
            if (memcmp(digest, want, 24) == 0) {
                printf("HIT va=%#llx key=", (unsigned long long)(st + o));
                for (int i = 0; i < 16; i++) printf("%02x", b[o+i]);
                printf("\n"); fflush(stdout); found = 1;
            }
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 7) { fprintf(stderr, "usage: %s dump keydata local srv authcheck want\n", argv[0]); return 2; }
    hex2bin(argv[2], KeyData, 64); hex2bin(argv[3], msg, 32);
    hex2bin(argv[4], msg + 32, 32); hex2bin(argv[5], msg + 64, 32); hex2bin(argv[6], want, 24);
    FILE *f = fopen(argv[1], "rb"); if (!f) { perror(argv[1]); return 2; }
    size_t cap = 1 << 18;
    bodies = malloc(cap * sizeof(*bodies)); starts = malloc(cap * sizeof(*starts)); lens = malloc(cap * sizeof(*lens));
    for (;;) {
        unsigned char h[24];
        if (fread(h, 1, 24, f) != 24) break;
        uint64_t st, len, nl; memcpy(&st, h, 8); memcpy(&len, h+8, 8); memcpy(&nl, h+16, 8);
        if (len == 0 || len > (1ull << 30) || nl > 512) break;
        if (fseek(f, (long)nl, SEEK_CUR) != 0) break;
        unsigned char *b = malloc(len);
        if (fread(b, 1, len, f) != len) { free(b); break; }
        if (nrec == cap) { cap *= 2; bodies = realloc(bodies, cap*sizeof(*bodies)); starts = realloc(starts, cap*sizeof(*starts)); lens = realloc(lens, cap*sizeof(*lens)); }
        bodies[nrec] = b; starts[nrec] = st; lens[nrec] = len; nrec++;
    }
    fclose(f);
    fprintf(stderr, "records %zu\n", nrec);
    int nt = 16; pthread_t th[16]; struct job jobs[16];
    size_t chunk = (nrec + nt - 1) / nt;
    for (int t = 0; t < nt; t++) { jobs[t].lo = t*chunk; jobs[t].hi = jobs[t].lo+chunk; if (jobs[t].hi > nrec) jobs[t].hi = nrec; pthread_create(&th[t], NULL, worker, &jobs[t]); }
    for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
    fprintf(stderr, found ? "found\n" : "not found\n");
    return found ? 0 : 1;
}
