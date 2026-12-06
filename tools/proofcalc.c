// proofcalc - compute the modern (12.x) WoW world-auth values.
//
//   proofcalc <keydata-hex> <buildkey-hex> <local-challenge-hex> <server-challenge-hex>
//
// keydata        = clientSecret[32] || JoinSecret[32]   (from the bnet realm join)
// buildkey       = 16-byte per-build auth key (see below)
// localChallenge = the 32-byte value sent in CMSG_AUTH_SESSION
// serverChallenge= bytes 32..64 of the SMSG_AUTH_CHALLENGE payload
//
// Outputs:
//   digest      = HMAC-SHA512(SHA512(keydata || buildkey),
//                             localChallenge || serverChallenge || AuthCheckSeed)[0:24]
//   sessionKey  = SessionKeyGenerator_SHA512(
//                    HMAC-SHA512(SHA512(keydata),
//                                serverChallenge || localChallenge || SessionKeySeed))[0:40]
//   encryptKey  = HMAC-SHA512(sessionKey,
//                             localChallenge || serverChallenge || EncryptionKeySeed)[0:32]
//
// Build: gcc -O3 -o proofcalc proofcalc.c -lcrypto

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>

static const unsigned char AuthCheckSeed[32] = {
    0xde,0x3a,0x2a,0x8e,0x6b,0x89,0x52,0x66,0x88,0x9d,0x7e,0x7a,0x77,0x1d,0x5d,0x1f,
    0x4e,0xd9,0x0c,0x23,0x9b,0xcd,0x0e,0xdc,0xd2,0xe8,0x04,0x3a,0x68,0x64,0xc7,0xb0
};
static const unsigned char SessionKeySeed[32] = {
    0xe8,0x1e,0x8b,0x59,0x27,0x62,0x1e,0xaa,0x86,0x15,0x18,0xea,0xc0,0xbf,0x66,0x8c,
    0x6d,0xbf,0x83,0x93,0xbc,0xaa,0x80,0x52,0x5b,0x1e,0xdc,0x23,0xa0,0x12,0xb7,0x50
};
static const unsigned char EncryptionKeySeed[32] = {
    0x71,0xc9,0xed,0x5a,0xa7,0x0e,0x4d,0xff,0x4c,0x36,0xa6,0x5a,0x3e,0x46,0x8a,0x4a,
    0x5d,0xa1,0x48,0xc8,0x30,0x47,0x4a,0xde,0xf6,0x0d,0x6c,0xbe,0x6f,0xe4,0x55,0x73
};

static int hex2bin(const char *h, unsigned char *o, size_t n) {
    if (strlen(h) != 2 * n) return 0;
    for (size_t i = 0; i < n; i++) { unsigned v; if (sscanf(h + 2*i, "%2x", &v) != 1) return 0; o[i] = (unsigned char)v; }
    return 1;
}

static void sha512(const unsigned char *in, size_t n, unsigned char out[64]) { SHA512(in, n, out); }
static void hmac512(const unsigned char *key, size_t kn, const unsigned char *in, size_t n, unsigned char out[64]) {
    unsigned int l = 0; HMAC(EVP_sha512(), key, (int)kn, in, n, out, &l);
}

// SessionKeyGenerator<SHA512>: o1=H(a), o2=H(b), o0=H(o1||0||o2), then o0=H(o1||o0||o2).
static void session_key_gen(const unsigned char in[64], unsigned char *out, size_t n) {
    unsigned char o1[64], o2[64], z[64] = {0}, buf[192], o0[64];
    sha512(in, 32, o1);
    sha512(in + 32, 32, o2);
    memcpy(buf, o1, 64); memcpy(buf + 64, z, 64); memcpy(buf + 128, o2, 64);
    sha512(buf, sizeof buf, o0);
    size_t done = 0;
    while (done < n) {
        size_t take = (n - done) < 64 ? (n - done) : 64;
        memcpy(out + done, o0, take); done += take;
        if (done < n) {
            memcpy(buf, o1, 64); memcpy(buf + 64, o0, 64); memcpy(buf + 128, o2, 64);
            sha512(buf, sizeof buf, o0);
        }
    }
}

static void print_hex(const char *name, const unsigned char *b, size_t n) {
    printf("%s ", name);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s keydata-hex buildkey-hex local-challenge-hex server-challenge-hex\n", argv[0]);
        return 2;
    }
    unsigned char keydata[64], buildkey[16], lc[32], sc[32];
    if (!hex2bin(argv[1], keydata, 64) || !hex2bin(argv[2], buildkey, 16) ||
        !hex2bin(argv[3], lc, 32) || !hex2bin(argv[4], sc, 32)) {
        fprintf(stderr, "bad hex length\n"); return 2;
    }

    unsigned char dkin[80], dk[64], msg[96], digest[64];
    memcpy(dkin, keydata, 64); memcpy(dkin + 64, buildkey, 16);
    sha512(dkin, sizeof dkin, dk);
    memcpy(msg, lc, 32); memcpy(msg + 32, sc, 32); memcpy(msg + 64, AuthCheckSeed, 32);
    hmac512(dk, 64, msg, sizeof msg, digest);
    print_hex("digest", digest, 24);

    unsigned char kh[64], kin[96], h[64], session[40];
    sha512(keydata, 64, kh);
    memcpy(kin, sc, 32); memcpy(kin + 32, lc, 32); memcpy(kin + 64, SessionKeySeed, 32);
    hmac512(kh, 64, kin, sizeof kin, h);
    session_key_gen(h, session, sizeof session);
    print_hex("sessionKey", session, 40);

    unsigned char ein[96], eout[64];
    memcpy(ein, lc, 32); memcpy(ein + 32, sc, 32); memcpy(ein + 64, EncryptionKeySeed, 32);
    hmac512(session, 40, ein, sizeof ein, eout);
    print_hex("encryptKey", eout, 32);
    return 0;
}
