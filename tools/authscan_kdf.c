// authscan_kdf - look for the session key as *message material* in the digest,
// the way the classic WoW auth digest is built:
//
//     SHA384(serverSeed || clientSeed || sessionKey) == proof
//
// (and order/length variants).  Complements authscan, which only tests
// HMAC(key, message).
//
//   authscan_kdf <dir> [align] [keylen_csv]
//
// Build: gcc -O2 -Wno-deprecated-declarations -o authscan_kdf authscan_kdf.c -lcrypto

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <openssl/sha.h>

static unsigned char *readfile(const char *path, size_t *out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return NULL; }
    unsigned char *b = malloc((size_t)n);
    if (!b) { fclose(f); return NULL; }
    if (fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); fclose(f); return NULL; }
    fclose(f); *out = (size_t)n; return b;
}
static uint32_t u32(const unsigned char *b) { uint32_t v; memcpy(&v, b, 4); return v; }

static void sha384_cat(const unsigned char *a, size_t an,
                       const unsigned char *b, size_t bn,
                       const unsigned char *c, size_t cn,
                       unsigned char out[48])
{
    SHA512_CTX ctx;
    SHA384_Init(&ctx);
    if (an) SHA384_Update(&ctx, a, an);
    if (bn) SHA384_Update(&ctx, b, bn);
    if (cn) SHA384_Update(&ctx, c, cn);
    SHA384_Final(out, &ctx);
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <dir> [align] [keylen_csv]\n", argv[0]); return 2; }
    const char *dir = argv[1];
    int align = argc > 2 ? atoi(argv[2]) : 8;
    const char *kls = argc > 3 ? argv[3] : "40,32,16,20,48,64";

    char path[1024]; size_t an = 0, cn = 0;
    snprintf(path, sizeof path, "%s/auth.bin", dir);
    unsigned char *auth = readfile(path, &an);
    snprintf(path, sizeof path, "%s/challenge.bin", dir);
    unsigned char *chal = readfile(path, &cn);
    if (!auth || !chal) { fprintf(stderr, "missing auth/challenge\n"); return 2; }

    size_t asz = u32(auth);
    const unsigned char *pay = auth + 16 + 4;
    const unsigned char *seed = pay + 20;
    const unsigned char *proof = pay + 28;
    size_t csz = u32(chal);
    const unsigned char *ch = chal + 16 + 4;
    size_t chn = csz > 4 ? csz - 4 : 0;

    const unsigned char *srv_a = ch + 4; size_t srv_a_n = chn > 4 ? (chn - 4 < 32 ? chn - 4 : 32) : 0;
    const unsigned char *srv_b = ch;     size_t srv_b_n = chn < 32 ? chn : 32;

    int keylens[8], nkl = 0;
    { char tmp[64]; snprintf(tmp, sizeof tmp, "%s", kls);
      for (char *s = strtok(tmp, ","); s && nkl < 8; s = strtok(NULL, ",")) keylens[nkl++] = atoi(s); }

    snprintf(path, sizeof path, "%s/auth_mem.bin", dir);
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "missing auth_mem.bin\n"); return 2; }

    unsigned long long total = 0, tested = 0;
    unsigned char out[48];
    int found = 0;
    uint64_t faddr = 0; int fkl = 0; unsigned char fkey[64]; char fname[256] = {0};
    const char *fvariant = "";

    for (;;) {
        uint64_t hdr[3];
        if (fread(hdr, sizeof hdr, 1, f) != 1) break;
        uint64_t addr = hdr[0], len = hdr[1], nl = hdr[2];
        char *name = malloc(nl + 1);
        if (nl && fread(name, 1, nl, f) != nl) { free(name); break; }
        name[nl] = 0;
        unsigned char *data = malloc(len ? len : 1);
        if (len && fread(data, 1, len, f) != len) { free(name); free(data); break; }
        total += len;

        for (int ki = 0; ki < nkl && !found; ki++) {
            int kl = keylens[ki];
            if ((size_t)kl > len) continue;
            for (size_t off = 0; off + (size_t)kl <= len; off += (size_t)align) {
                const unsigned char *K = data + off;
                const char *v = NULL;
                sha384_cat(srv_a, srv_a_n, seed, 8, K, (size_t)kl, out); tested++;
                if (!memcmp(out, proof, 48)) v = "srvA+cs8+K";
                if (!v) { sha384_cat(srv_a, srv_a_n, seed, 4, K, (size_t)kl, out); tested++;
                          if (!memcmp(out, proof, 48)) v = "srvA+cs4+K"; }
                if (!v) { sha384_cat(srv_b, srv_b_n, seed, 8, K, (size_t)kl, out); tested++;
                          if (!memcmp(out, proof, 48)) v = "srvB+cs8+K"; }
                if (!v) { sha384_cat(K, (size_t)kl, srv_a, srv_a_n, seed, 8, out); tested++;
                          if (!memcmp(out, proof, 48)) v = "K+srvA+cs8"; }
                if (!v) { sha384_cat(seed, 8, srv_a, srv_a_n, K, (size_t)kl, out); tested++;
                          if (!memcmp(out, proof, 48)) v = "cs8+srvA+K"; }
                // classic ordering: clientSeed(4) || serverSeed(4) || key
                if (!v) { sha384_cat(seed, 4, ch, 4, K, (size_t)kl, out); tested++;
                          if (!memcmp(out, proof, 48)) v = "cs4+ch0_4+K"; }
                if (!v) { sha384_cat(seed, 4, ch + 4, 4, K, (size_t)kl, out); tested++;
                          if (!memcmp(out, proof, 48)) v = "cs4+ch4_8+K"; }
                if (!v) { sha384_cat(seed, 8, ch + 4, 4, K, (size_t)kl, out); tested++;
                          if (!memcmp(out, proof, 48)) v = "cs8+ch4_8+K"; }
                if (!v) { sha384_cat(ch + 4, 4, seed, 4, K, (size_t)kl, out); tested++;
                          if (!memcmp(out, proof, 48)) v = "ch4_8+cs4+K"; }
                if (v) {
                    found = 1; faddr = addr + off; fkl = kl; fvariant = v;
                    memcpy(fkey, K, (size_t)kl);
                    snprintf(fname, sizeof fname, "%s", name);
                    break;
                }
            }
        }
        free(name); free(data);
        if (found) break;
    }
    fclose(f);

    if (found) {
        printf("*** KEY FOUND at %#llx region=%s len=%d variant=%s\n",
               (unsigned long long)faddr, fname, fkl, fvariant);
        printf("    key = ");
        for (int i = 0; i < fkl; i++) printf("%02x", fkey[i]);
        printf("\n");
        return 0;
    }
    printf("no key found (MiB=%llu candidates=%llu)\n", total / 1048576, tested);
    return 1;
}
