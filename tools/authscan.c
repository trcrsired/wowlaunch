// authscan - fast full-dump scanner for the authdump probe.
//
//   authscan <dir> [align] [keylen_csv] [--all]
//
// Reads <dir>/auth.bin, <dir>/challenge.bin and <dir>/auth_mem.bin and looks
// for a raw window K in the dumped memory such that
//     HMAC-SHA384(K, message) == the 48-byte proof in auth.bin
// for message in {challenge, challenge[4:], clientseed+challenge, ...}.
//
// Build: gcc -O2 -Wno-deprecated-declarations -o authscan authscan.c -lcrypto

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
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return NULL; }
    unsigned char *b = malloc((size_t)n);
    if (!b) { fclose(f); return NULL; }
    if (fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); fclose(f); return NULL; }
    fclose(f);
    *out = (size_t)n;
    return b;
}

static uint32_t u32(const unsigned char *b) { uint32_t v; memcpy(&v, b, 4); return v; }

static void hmac_sha384(const unsigned char *key, size_t kl,
                        const unsigned char *msg, size_t ml,
                        unsigned char out[48])
{
    unsigned char k[128], ipad[128], opad[128], inner[48];
    SHA512_CTX ctx;
    memset(k, 0, sizeof k);
    if (kl > 128) {
        SHA384(key, kl, k);
    } else {
        memcpy(k, key, kl);
    }
    for (int i = 0; i < 128; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    SHA384_Init(&ctx);
    SHA384_Update(&ctx, ipad, 128);
    SHA384_Update(&ctx, msg, ml);
    SHA384_Final(inner, &ctx);
    SHA384_Init(&ctx);
    SHA384_Update(&ctx, opad, 128);
    SHA384_Update(&ctx, inner, 48);
    SHA384_Final(out, &ctx);
}

struct msg { const char *name; const unsigned char *p; size_t n; };

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <dir> [align] [keylen_csv] [--all]\n", argv[0]);
        return 2;
    }
    const char *dir = argv[1];
    int align = argc > 2 ? atoi(argv[2]) : 4;
    if (align < 1) align = 1;
    const char *kls = argc > 3 && argv[3][0] != '-' ? argv[3] : "32,40,16,48,64,20";
    int all = 0;
    for (int i = 2; i < argc; i++) if (!strcmp(argv[i], "--all")) all = 1;

    char path[1024];
    size_t an = 0, cn = 0;
    snprintf(path, sizeof path, "%s/auth.bin", dir);
    unsigned char *auth = readfile(path, &an);
    snprintf(path, sizeof path, "%s/challenge.bin", dir);
    unsigned char *chal = readfile(path, &cn);
    if (!auth || !chal) { fprintf(stderr, "missing auth.bin/challenge.bin\n"); return 2; }

    size_t asz = u32(auth);
    const unsigned char *pay = auth + 16 + 4;
    if (16 + asz > an) { fprintf(stderr, "bad auth size\n"); return 2; }
    const unsigned char *seed = pay + 20;
    const unsigned char *proof = pay + 28;
    uint32_t tl = u32(pay + 77);
    const unsigned char *ticket = pay + 81;
    if (81 + tl > asz) tl = 0;

    size_t csz = u32(chal);
    const unsigned char *ch = chal + 16 + 4;
    size_t chn = csz > 4 ? csz - 4 : 0;
    (void)chn;

    unsigned char *m_ch = malloc(chn), *m_ch4 = malloc(chn), *m_seedch = malloc(8 + chn),
                  *m_chseed = malloc(chn + 8), *m_ch32 = malloc(32),
                  *m_tickch = malloc(tl + chn), *m_chtick = malloc(chn + tl);
    memcpy(m_ch, ch, chn);
    memcpy(m_ch4, ch + 4, chn > 4 ? chn - 4 : 0);
    memcpy(m_seedch, seed, 8); memcpy(m_seedch + 8, ch, chn);
    memcpy(m_chseed, ch, chn); memcpy(m_chseed + chn, seed, 8);
    memcpy(m_ch32, ch, 32);
    memcpy(m_tickch, ticket, tl); memcpy(m_tickch + tl, ch, chn);
    memcpy(m_chtick, ch, chn); memcpy(m_chtick + chn, ticket, tl);

    struct msg msgs[] = {
        {"challenge", m_ch, chn},
        {"challenge4", m_ch4, chn > 4 ? chn - 4 : 0},
        {"clientseed+challenge", m_seedch, 8 + chn},
        {"challenge+clientseed", m_chseed, chn + 8},
        {"challenge32", m_ch32, 32},
        {"challenge+ticket", m_chtick, chn + tl},
        {"ticket+challenge", m_tickch, tl + chn},
    };
    int nmsg = all ? 7 : 4;   // default: the four likely ones

    int keylens[8], nkl = 0;
    {
        char tmp[64];
        snprintf(tmp, sizeof tmp, "%s", kls);
        for (char *s = strtok(tmp, ","); s && nkl < 8; s = strtok(NULL, ","))
            keylens[nkl++] = atoi(s);
    }

    snprintf(path, sizeof path, "%s/auth_mem.bin", dir);
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "missing auth_mem.bin\n"); return 2; }

    unsigned long long total = 0, tested = 0;
    unsigned char out[48];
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

        for (int ki = 0; ki < nkl; ki++) {
            int kl = keylens[ki];
            if ((size_t)kl > len) continue;
            for (size_t off = 0; off + (size_t)kl <= len; off += (size_t)align) {
                for (int mi = 0; mi < nmsg; mi++) {
                    hmac_sha384(data + off, (size_t)kl, msgs[mi].p, msgs[mi].n, out);
                    tested++;
                    if (!memcmp(out, proof, 48)) {
                        printf("*** KEY FOUND at %#llx (+%#zx) region=%s len=%d msg=%s\n",
                               (unsigned long long)(addr + off), off, name, kl, msgs[mi].name);
                        printf("    key = ");
                        for (int i = 0; i < kl; i++) printf("%02x", data[off + i]);
                        printf("\n");
                        free(name); free(data); fclose(f);
                        return 0;
                    }
                }
            }
        }
        free(name);
        free(data);
    }
    fclose(f);
    printf("no key found (regions=%llu MiB, candidates=%llu)\n",
           total / 1048576, tested);
    return 1;
}
