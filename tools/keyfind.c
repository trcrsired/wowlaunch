// keyfind - find the 16-byte world-auth build key in the client image.
//
// Digest = HMAC-SHA512( SHA512(KeyData || buildKey16),
//                       LocalChallenge || ServerChallenge || AuthCheckSeed )[0:24]
//
// Build: gcc -O3 -pthread -o keyfind keyfind.c -lcrypto
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>

static unsigned char *img;
static size_t imgsz;
static unsigned char KeyData[64];
static unsigned char msg[96];
static unsigned char want[24];
static int nthreads;
static volatile int found;

struct job { size_t lo, hi; int rev; };

static void hex2bin(const char *h, unsigned char *o, size_t n) {
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2*i, "%2x", &v); o[i] = (unsigned char)v; }
}

static void *worker(void *arg) {
    struct job *j = arg;
    unsigned char dk[64], inner[128], outer[64], digest[64];
    for (size_t off = j->lo; off + 16 <= j->hi && !found; off += 8) {
        unsigned char buf[80];
        if (!j->rev) { memcpy(buf, KeyData, 64); memcpy(buf + 64, img + off, 16); }
        else { memcpy(buf, img + off, 16); memcpy(buf + 16, KeyData, 64); }
        SHA512(buf, 80, dk);
        unsigned int dl = 0;
        HMAC(EVP_sha512(), dk, 64, msg, 96, digest, &dl);
        if (memcmp(digest, want, 24) == 0) {
            printf("HIT off=%#zx rev=%d key=", off, j->rev);
            for (int i = 0; i < 16; i++) printf("%02x", img[off+i]);
            printf("\n"); fflush(stdout);
            found = 1;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 7) { fprintf(stderr, "usage: %s image keydatahex localhex srvsrvhex authcheckhex wanthex [step]\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "rb"); if (!f) { perror(argv[1]); return 2; }
    fseek(f, 0, SEEK_END); long l = ftell(f); fseek(f, 0, SEEK_SET);
    imgsz = (size_t)l; img = malloc(imgsz);
    if (fread(img, 1, imgsz, f) != imgsz) { perror("read"); return 2; }
    fclose(f);
    hex2bin(argv[2], KeyData, 64);
    hex2bin(argv[3], msg, 32);
    hex2bin(argv[4], msg + 32, 32);
    hex2bin(argv[5], msg + 64, 32);
    hex2bin(argv[6], want, 24);
    nthreads = 16;
    pthread_t th[16]; struct job jobs[16];
    size_t chunk = imgsz / nthreads + 1;
    for (int t = 0; t < nthreads; t++) {
        jobs[t].lo = t * chunk; jobs[t].hi = jobs[t].lo + chunk; if (jobs[t].hi > imgsz) jobs[t].hi = imgsz;
        jobs[t].rev = 0;
        pthread_create(&th[t], NULL, worker, &jobs[t]);
    }
    for (int t = 0; t < nthreads; t++) pthread_join(th[t], NULL);
    if (!found) {
        for (int t = 0; t < nthreads; t++) { jobs[t].rev = 1; pthread_create(&th[t], NULL, worker, &jobs[t]); }
        for (int t = 0; t < nthreads; t++) pthread_join(th[t], NULL);
    }
    fprintf(stderr, found ? "found\n" : "not found\n");
    return found ? 0 : 1;
}
