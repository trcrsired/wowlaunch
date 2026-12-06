// b2scan - find the 40-byte BLAKE2b key used in the WoW world-auth proof.
//
//   b2scan <dump> <auth.bin> <challenge.bin> <shard> <nshards>
//
// The proof routine (RVA 0x42e9030) computes:
//   h1 = BLAKE2b-512(key=K(40), msg = challenge64 || const)
//   h2 = BLAKE2b-512(keyblock(K,128) || h1)
// and the proof is a slice of h1/h2.  Scans every 8-aligned 40-byte window in
// the dump as K.
//
// Build: gcc -O3 -o b2scan b2scan.c -lsodium

#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

static unsigned char *readf(const char *p, size_t *n) {
    FILE *f = fopen(p, "rb"); if (!f) { perror(p); exit(2); }
    fseek(f, 0, SEEK_END); long l = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *b = malloc(l ? (size_t)l : 1);
    if (fread(b, 1, (size_t)l, f) != (size_t)l) { perror("read"); exit(2); }
    fclose(f); *n = (size_t)l; return b;
}

static const unsigned char const1[32] = {
 0x71,0xc9,0xed,0x5a,0xa7,0x0e,0x4d,0xff,0x4c,0x36,0xa6,0x5a,0x3e,0x46,0x8a,0x4a,
 0x5d,0xa1,0x48,0xc8,0x30,0x47,0x4a,0xde,0xf6,0x0d,0x6c,0xbe,0x6f,0xe4,0x55,0x73};
static const unsigned char const2[32] = {
 0x56,0x5c,0x61,0x9c,0x48,0x3a,0x52,0x1f,0x61,0x5d,0x05,0x49,0xb2,0x9a,0x39,0xbf,
 0x4b,0x97,0xb0,0x1b,0xf9,0x6c,0xde,0xd6,0x80,0x1d,0xab,0x26,0x02,0xa9,0x9b,0x9d};

static unsigned char proof[48];
static unsigned char ch64[64];
static unsigned char cseed[8];
static unsigned char msgs[8][256];
static size_t mlen[8];
static int nm;

static void addmsg(const void *a, size_t an, const void *b, size_t bn) {
    unsigned char *m = msgs[nm];
    memcpy(m, a, an); if (bn) memcpy(m + an, b, bn);
    mlen[nm] = an + bn; nm++;
}

int main(int argc, char **argv) {
    if (argc < 6) { fprintf(stderr, "usage: %s dump auth challenge shard nshards\n", argv[0]); return 2; }
    if (sodium_init() < 0) return 2;
    size_t an, cn;
    unsigned char *A = readf(argv[2], &an), *C = readf(argv[3], &cn);
    if (an < 96 || cn < 85) return 2;
    memcpy(proof, A + 0x30, 48);
    memcpy(cseed, A + 0x28, 8);
    const unsigned char *chal = C + 20;
    memcpy(ch64, chal, 64);           // seed16 || P
    int shard = atoi(argv[4]), nsh = atoi(argv[5]);

    // message variants: challenge halves + static constants
    addmsg(ch64, 64, const1, 32);                 // 0
    addmsg(ch64, 64, const2, 32);                 // 1
    addmsg(ch64, 64, NULL, 0);                    // 2
    addmsg(const1, 32, ch64, 64);                 // 3
    addmsg(ch64, 64, cseed, 8);                   // 4
    { unsigned char t[72]; memcpy(t, ch64, 64); memcpy(t+64, cseed, 8); addmsg(t,72,const1,32); } // 5
    addmsg(ch64 + 32, 32, ch64, 32);              // 6 (swapped halves)
    addmsg(ch64 + 32, 32, ch64, 32);              // 7 placeholder

    FILE *f = fopen(argv[1], "rb"); if (!f) { perror(argv[1]); return 2; }
    unsigned char *data = malloc(1 << 20);
    long long gtested = 0;
    for (;;) {
        unsigned char hdr[24];
        if (fread(hdr, 1, 24, f) != 24) break;
        uint64_t start, len, nl;
        memcpy(&start, hdr, 8); memcpy(&len, hdr+8, 8); memcpy(&nl, hdr+16, 8);
        if (len == 0 || len > (1ull << 30) || nl > 512) break;
        unsigned char path[513]; if (fread(path, 1, (size_t)nl, f) != nl) break;
        path[nl] = 0;
        unsigned char *buf = malloc((size_t)len);
        if (!buf) break;
        if (fread(buf, 1, (size_t)len, f) != len) { free(buf); break; }
        for (size_t o = 0; o + 40 <= len; o += 8) {
            uint64_t va = start + o;
            if ((va >> 3) % (uint64_t)nsh != (uint64_t)shard) continue;
            const unsigned char *K = buf + o;
            gtested++;
            unsigned char kb[128]; memset(kb, 0, 128); memcpy(kb, K, 40);
            for (int m = 0; m < 2; m++) {
                if (m == 7) continue;
                unsigned char h1[64], h2[64];
                crypto_generichash_blake2b(h1, 64, msgs[m], mlen[m], K, 40);
                unsigned char in[192]; memcpy(in, kb, 128); memcpy(in + 128, h1, 64);
                crypto_generichash_blake2b(h2, 64, in, 192, NULL, 0);
                if (getenv("B2DEBUG") && va == start + 0x100) {
                    fprintf(stderr, "DBG key=");
                    for (int i=0;i<40;i++) fprintf(stderr,"%02x",K[i]);
                    fprintf(stderr," msg=");
                    for (int i=0;i<96;i++) fprintf(stderr,"%02x",msgs[0][i]);
                    fprintf(stderr," h1=");
                    for (int i=0;i<8;i++) fprintf(stderr,"%02x",h1[i]);
                    fprintf(stderr,"\n");
                }
                int hit = 0;
                if (!memcmp(h2, proof, 32)) hit = 1;
                else if (!memcmp(h2, proof + 8, 32)) hit = 2;
                else if (!memcmp(h2, proof + 16, 32)) hit = 3;
                else if (!memcmp(h2, proof, 24)) hit = 4;
                else if (!memcmp(h2, proof + 24, 24)) hit = 5;
                else if (!memcmp(h1, proof, 32)) hit = 6;
                else if (!memcmp(h1, proof + 8, 32)) hit = 7;
                else if (!memcmp(h1, proof + 16, 32)) hit = 8;
                if (hit) {
                    printf("HIT va=%#llx msg=%d kind=%d key=", (unsigned long long)va, m, hit);
                    for (int i = 0; i < 40; i++) printf("%02x", K[i]);
                    printf(" map=%s\n", path); fflush(stdout);
                }
            }
        }
        free(buf);
    }
    fprintf(stderr, "shard %d tested %lld\n", shard, gtested);
    fclose(f);
    return 0;
}
