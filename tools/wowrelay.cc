// wowrelay - transparent relay for the native ARM64 WoW client's world auth.
//
// The client connects to the CN login IP:port.  That IP is aliased to loopback,
// so a connection arrives here.  We relay it to a Linux hop that dials the real
// server.  The client's 941/942-byte CMSG_AUTH_SESSION is held until the digest
// has been recomputed with the x64 CN build key, then forwarded.
//
// Layout facts (from the captured packet):
//   +0x00  u16 size (payload size, total = 16 + size)
//   +0x10  01 00 46 00   (auth signature prefix; 12 zero bytes before it)
//   +0x28  localChallenge[32]
//   +0x48  digest[24]
//
// The connection object is found by scanning the client for localChallenge, then
// trying (serverChallenge, KeyData) byte offsets around it until the pair
// reproduces the packet digest with a known client key.  The same KeyData and
// serverChallenge then produce the digest for the x64 CN key.
//
// Usage: wowrelay <listen_ip> <listen_port> <upstream_ip> <upstream_port> [pid]

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

static const uint8_t SEED[32] = {
    0xde, 0x3a, 0x2a, 0x8e, 0x6b, 0x89, 0x52, 0x66,
    0x88, 0x9d, 0x7e, 0x7a, 0x77, 0x1d, 0x5d, 0x1f,
    0x4e, 0xd9, 0x0c, 0x23, 0x9b, 0xcd, 0x0e, 0xdc,
    0xd2, 0xe8, 0x04, 0x3a, 0x68, 0x64, 0xc7, 0xb0};

static const uint8_t KEY_A300[16] = {0xa3, 0x00, 0x60, 0x20, 0xe1, 0x83, 0xd2, 0x08,
                                     0xc9, 0x86, 0xc9, 0x04, 0xc8, 0x82, 0xcc, 0x09};
static const uint8_t KEY_284B[16] = {0x28, 0x4b, 0x26, 0x43, 0x04, 0x6b, 0x06, 0x3c,
                                     0xc7, 0xab, 0xa9, 0x1c, 0x33, 0xe9, 0x02, 0xe7};
static const uint8_t KEY_5FCC[16] = {0x5f, 0xcc, 0x3b, 0xc1, 0xe9, 0xd9, 0x4e, 0x70,
                                     0xfd, 0x73, 0x4d, 0xf5, 0x6b, 0x00, 0xf9, 0xac};

// Session/encryption key derivation seeds (from docs/PROTOCOL.md).
static const uint8_t SEED_SESSION[32] = {
    0xe8, 0x1e, 0x8b, 0x59, 0x27, 0x62, 0x1e, 0xaa, 0x86, 0x15, 0x18, 0xea, 0xc0, 0xbf, 0x66, 0x8c,
    0x6d, 0xbf, 0x83, 0x93, 0xbc, 0xaa, 0x80, 0x52, 0x5b, 0x1e, 0xdc, 0x23, 0xa0, 0x12, 0xb7, 0x50};
static const uint8_t SEED_ENCRYPT[32] = {
    0x71, 0xc9, 0xed, 0x5a, 0xa7, 0x0e, 0x4d, 0xff, 0x4c, 0x36, 0xa6, 0x5a, 0x3e, 0x46, 0x8a, 0x4a,
    0x5d, 0xa1, 0x48, 0xc8, 0x30, 0x47, 0x4a, 0xde, 0xf6, 0x0d, 0x6c, 0xbe, 0x6f, 0xe4, 0x55, 0x73};

// Native-x64 donor session transplanted into the ARM64 client.
static uint8_t g_donor_kd[64];
static uint8_t g_donor_ticket[4096];
static uint32_t g_donor_ticket_len;
static int g_have_donor;
static int g_donor_capture;


static FILE *g_log;
static BCRYPT_ALG_HANDLE g_sha, g_hmac;
static DWORD g_pid;
static int g_done;
static uint8_t g_sc[32];
static int g_have_sc;
static int g_pid_fixed;

static void loghex(const char *tag, const uint8_t *p, int n)
{
    fprintf(g_log, "%s", tag);
    for (int i = 0; i < n; i++) fprintf(g_log, "%02x", p[i]);
    fprintf(g_log, "\n");
    fflush(g_log);
}

static void logf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fflush(g_log);
}

static int sha512(const uint8_t *data, size_t len, uint8_t out[64])
{
    return BCryptHash(g_sha, NULL, 0, (PUCHAR)data, (ULONG)len, out, 64) >= 0;
}

static int hmac512(const uint8_t *key, size_t klen, const uint8_t *data, size_t len, uint8_t out[64])
{
    return BCryptHash(g_hmac, (PUCHAR)key, (ULONG)klen, (PUCHAR)data, (ULONG)len, out, 64) >= 0;
}

static DWORD find_pid(const char *name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof pe;
    DWORD pid = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

// Find copies of a 32-byte needle in committed writable memory.
static int find_copies(HANDLE proc, const uint8_t *needle, uint64_t *hits, int max)
{
    const size_t CH = 1u << 20;
    uint8_t *buf = (uint8_t *)malloc(CH);
    int n = 0;
    uint64_t addr = 0;
    if (!buf) return 0;
    for (;;) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQueryEx(proc, (LPCVOID)(uintptr_t)addr, &mbi, sizeof mbi)) break;
        uint64_t base = (uint64_t)(uintptr_t)mbi.BaseAddress;
        uint64_t size = (uint64_t)mbi.RegionSize;
        DWORD prot = mbi.Protect;
        int writable = (prot & 0xff) == PAGE_READWRITE || (prot & 0xff) == PAGE_WRITECOPY ||
                       (prot & 0xff) == PAGE_EXECUTE_READWRITE || (prot & 0xff) == PAGE_EXECUTE_WRITECOPY;
        if (mbi.State == MEM_COMMIT && writable && !(prot & PAGE_GUARD)) {
            for (uint64_t off = 0; off < size; off += CH) {
                SIZE_T want = (SIZE_T)((size - off) < CH ? (size - off) : CH);
                SIZE_T got = 0;
                if (!ReadProcessMemory(proc, (LPCVOID)(uintptr_t)(base + off), buf, want, &got) || got < 32) continue;
                for (SIZE_T i = 0; i + 32 <= got; i++) {
                    if (memcmp(buf + i, needle, 32) == 0 && n < max) {
                        hits[n++] = base + off + i;
                    }
                }
            }
        }
        uint64_t next = base + size;
        if (next <= addr) break;
        addr = next;
    }
    free(buf);
    return n;
}

static int read_window(HANDLE proc, uint64_t hit, uint8_t *win, size_t len)
{
    // Prefer a window that starts 0x400 before the hit.
    if (hit >= 0x400) {
        SIZE_T got = 0;
        if (ReadProcessMemory(proc, (LPCVOID)(uintptr_t)(hit - 0x400), win, len, &got) && got == len)
            return 1;
    }
    SIZE_T got = 0;
    memset(win, 0, len);
    if (ReadProcessMemory(proc, (LPCVOID)(uintptr_t)(hit - 0x200), win + 0x200, len - 0x200, &got))
        return 1;
    return 0;
}

static int try_pair(const uint8_t *kd, const uint8_t *sc, const uint8_t *lc, const uint8_t *key,
                    const uint8_t *digest, uint8_t out[64])
{
    uint8_t kin[80], inner[64], msg[96];
    uint8_t mac[64];
    memcpy(kin, kd, 64);
    memcpy(kin + 64, key, 16);
    if (!sha512(kin, 80, inner)) return 0;
    memcpy(msg, lc, 32);
    memcpy(msg + 32, sc, 32);
    memcpy(msg + 64, SEED, 32);
    if (!hmac512(inner, 64, msg, 96, mac)) return 0;
    if (memcmp(mac, digest, 24) != 0) return 0;
    memcpy(out, mac, 64);
    return 1;
}

// HMAC(SHA512(KeyData || key), lc || sc || seed)[0:24]
static int compute_cn(const uint8_t *kd, const uint8_t *sc, const uint8_t *lc, const uint8_t *key, uint8_t out[24])
{
    uint8_t kin[80], inner[64], msg[96], mac[64];
    memcpy(kin, kd, 64);
    memcpy(kin + 64, key, 16);
    if (!sha512(kin, 80, inner)) return 0;
    memcpy(msg, lc, 32);
    memcpy(msg + 32, sc, 32);
    memcpy(msg + 64, SEED, 32);
    if (!hmac512(inner, 64, msg, 96, mac)) return 0;
    memcpy(out, mac, 24);
    return 1;
}

// Session and encryption keys derived from a KeyData blob and the connection
// challenges.  These do not depend on the build key, so replacing them in the
// client's writable connection object makes its stream match the server's for
// the transplanted donor session.
static int compute_session_keys(const uint8_t kd[64], const uint8_t *lc, const uint8_t *sc,
                                uint8_t sk[40], uint8_t ek[32])
{
    uint8_t kdhash[64], in64[64], msg[96], o1[64], o2[64], o0[64], tmp[192], ek64[64];
    if (!sha512(kd, 64, kdhash)) return 0;
    memcpy(msg, sc, 32);
    memcpy(msg + 32, lc, 32);
    memcpy(msg + 64, SEED_SESSION, 32);
    if (!hmac512(kdhash, 64, msg, 96, in64)) return 0;
    if (!sha512(in64, 32, o1)) return 0;
    if (!sha512(in64 + 32, 32, o2)) return 0;
    memset(tmp, 0, sizeof tmp);
    memcpy(tmp, o1, 64);
    memcpy(tmp + 128, o2, 64);
    if (!sha512(tmp, 192, o0)) return 0;
    memcpy(sk, o0, 40);
    memcpy(msg, lc, 32);
    memcpy(msg + 32, sc, 32);
    memcpy(msg + 64, SEED_ENCRYPT, 32);
    if (!hmac512(sk, 40, msg, 96, ek64)) return 0;
    memcpy(ek, ek64, 32);
    return 1;
}

static int read_range(HANDLE proc, uint64_t start, uint8_t *buf, size_t len)
{
    SIZE_T got = 0;
    return ReadProcessMemory(proc, (LPCVOID)(uintptr_t)start, buf, len, &got) && got == len;
}

static int64_t find_sub(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen)
{
    for (size_t i = 0; i + nlen <= hlen; i += 8)
        if (memcmp(hay + i, needle, nlen) == 0) return (int64_t)i;
    return INT64_MIN;
}

// Locate the client's live connection object from the localChallenge in the
// auth packet.
//
// The serverChallenge is known from the wire, so we do not need the client's
// build key at all.  We assume the x64 object layout (validated by the
// serverChallenge sitting at lc+0x20) and pin the layout by finding the 64-byte
// KeyData whose derived session/encryption keys match the values stored at the
// x64 slot offsets (lc-0x1e9 and lc+0x40).  That derivation is build-key
// independent, so it works even when we cannot reproduce the packet digest.
//
// With a donor KeyData we overwrite those two slots with the donor-derived keys
// and return the digest computed over the donor KeyData and the x64 CN key.
static int recover(const uint8_t *lc, const uint8_t *digest, const uint8_t *cn_key, uint8_t cn_out[24])
{
    const char *names[3] = {"a300", "284b", "5fcc"};
    const uint8_t *keys[3] = {KEY_A300, KEY_284B, KEY_5FCC};
    uint64_t hits[32];
    enum { WIN_BEFORE = 0x8000, WIN_AFTER = 0x8000 };
    const size_t W = WIN_BEFORE + WIN_AFTER;
    uint8_t *win = (uint8_t *)malloc(W);
    int n;

    if (!win) return 0;
    DWORD pid = (g_pid_fixed && g_pid) ? g_pid : find_pid("Wow-ARM64.exe");
    if (!pid) pid = g_pid;
    if (!pid) { logf("no Wow-ARM64.exe process\n"); free(win); return 0; }
    g_pid = pid;
    HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                                  PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc) { logf("OpenProcess(%lu) failed %lu\n", pid, GetLastError()); free(win); return 0; }

    n = find_copies(proc, lc, hits, 32);
    logf("localChallenge copies: %d\n", n);

    int best = -1, best_key = -1;
    size_t best_kd_pos = 0;
    uint8_t best_kd[64];
    int64_t sk_rel = INT64_MIN, ek_rel = INT64_MIN;

    for (int h = 0; h < n && best < 0; h++) {
        uint64_t start = hits[h] - WIN_BEFORE;
        if (!read_range(proc, start, win, W)) {
            logf("  lc copy %d: window unreadable\n", h);
            continue;
        }
        {
            char fn[64];
            sprintf(fn, "lcwin_%d.bin", h);
            FILE *f = fopen(fn, "wb");
            if (f) { fwrite(win, 1, W, f); fclose(f); }
        }
        int64_t sc_off = find_sub(win, W, g_sc, 32);
        logf("  lc copy %d: serverChallenge at lc%+lld\n", h,
             (long long)(sc_off == INT64_MIN ? INT64_MIN : sc_off - (int64_t)WIN_BEFORE));

        // The x64 layout stores sessionKey at sc-0x209 (= lc-0x1e9) and
        // encryptionKey at sc+0x20 (= lc+0x40).  Verify by finding the KeyData
        // that derives exactly those stored keys.
        const size_t p = WIN_BEFORE; // localChallenge position in win
        const int64_t sk_rel_x64 = -0x1e9, ek_rel_x64 = 0x40;
        const uint8_t *sk_slot = win + (int64_t)p + sk_rel_x64;
        const uint8_t *ek_slot = win + (int64_t)p + ek_rel_x64;
        // Fast path: the x64 layout puts KeyData at lc-0x229 (unaligned).
        {
            int64_t kdc = (int64_t)p - 0x229;
            uint8_t tsk[40], tek[32];
            if (kdc >= 0 && (size_t)kdc + 64 <= W &&
                compute_session_keys(win + kdc, lc, g_sc, tsk, tek) &&
                memcmp(tsk, sk_slot, 40) == 0 && memcmp(tek, ek_slot, 32) == 0) {
                best = h;
                best_kd_pos = (size_t)kdc;
                sk_rel = (int64_t)p + sk_rel_x64;
                ek_rel = (int64_t)p + ek_rel_x64;
                memcpy(best_kd, win + kdc, 64);
                logf("LAYOUT MATCH lc_copy=%d kd_rel=%+lld sk_rel=%+lld ek_rel=%+lld\n",
                     h, (long long)(kdc - (int64_t)WIN_BEFORE),
                     (long long)sk_rel_x64, (long long)ek_rel_x64);
            }
        }
        // General fallback: scan every byte (KeyData is not 8-byte aligned).
        for (size_t off = 0; best < 0 && off + 64 <= W; off += 1) {
            uint8_t tsk[40], tek[32];
            if (!compute_session_keys(win + off, lc, g_sc, tsk, tek)) continue;
            if (memcmp(tsk, sk_slot, 40) == 0 && memcmp(tek, ek_slot, 32) == 0) {
                best = h;
                best_kd_pos = off;
                sk_rel = (int64_t)p + sk_rel_x64;
                ek_rel = (int64_t)p + ek_rel_x64;
                memcpy(best_kd, win + off, 64);
                logf("LAYOUT MATCH(scan) lc_copy=%d kd_rel=%+lld sk_rel=%+lld ek_rel=%+lld\n",
                     h, (long long)((int64_t)off - (int64_t)WIN_BEFORE),
                     (long long)sk_rel_x64, (long long)ek_rel_x64);
                break;
            }
        }
        if (best >= 0) break;

        // Fallback: identify the client's build key from the packet digest, then
        // locate the derived key slots by value.
        for (int k = 0; k < 3 && best < 0; k++) {
            for (size_t off = 0; off + 64 <= W; off += 8) {
                uint8_t mac[64];
                if (try_pair(win + off, g_sc, lc, keys[k], digest, mac)) {
                    best = h;
                    best_key = k;
                    best_kd_pos = off;
                    memcpy(best_kd, win + off, 64);
                    logf("DIGEST MATCH lc_copy=%d key=%s kd_rel=%+lld\n", h, names[k],
                         (long long)((int64_t)off - (int64_t)WIN_BEFORE));
                    uint8_t tsk[40], tek[32];
                    if (compute_session_keys(best_kd, lc, g_sc, tsk, tek)) {
                        int64_t a = find_sub(win, W, tsk, 40);
                        int64_t b = find_sub(win, W, tek, 32);
                        if (a != INT64_MIN) sk_rel = a - (int64_t)WIN_BEFORE;
                        if (b != INT64_MIN) ek_rel = b - (int64_t)WIN_BEFORE;
                        logf("  sk_rel=%+lld ek_rel=%+lld\n",
                             (long long)(sk_rel == INT64_MIN ? INT64_MIN : sk_rel),
                             (long long)(ek_rel == INT64_MIN ? INT64_MIN : ek_rel));
                    }
                    break;
                }
            }
        }
    }
    if (best < 0) {
        logf("no KeyData candidate matched the client session keys or digest\n");
        free(win);
        CloseHandle(proc);
        return 0;
    }

    if (g_have_donor) {
        uint8_t dsk[40], dek[32];
        uint8_t ckd[64];
        SIZE_T w = 0;
        // Use the donor's full KeyData: the ticket was issued for that exact
        // client/join secret pair, and the CN world server verifies the digest
        // against the donor session.  Mixing our own clientSecret with the
        // donor JoinSecret makes the digest fail (0x800000E1/E2).
        memcpy(ckd, g_donor_kd, 64);
        logf("ckd donor kd=%02x%02x%02x%02x js=%02x%02x%02x%02x\n",
             ckd[0], ckd[1], ckd[2], ckd[3],
             ckd[32], ckd[33], ckd[34], ckd[35]);
        {
            int64_t kd_abs = (int64_t)hits[best] - (int64_t)WIN_BEFORE +
                             (int64_t)best_kd_pos;
            if (WriteProcessMemory(proc, (LPVOID)(uintptr_t)kd_abs,
                                   ckd, 64, &w))
                logf("KeyData(combined) substituted\n");
            else
                logf("KeyData write failed %lu\n", GetLastError());
        }
        if (compute_session_keys(ckd, lc, g_sc, dsk, dek)) {
            if (sk_rel != INT64_MIN) {
                if (WriteProcessMemory(proc, (LPVOID)(uintptr_t)((int64_t)hits[best] + sk_rel),
                                       dsk, 40, &w))
                    logf("sessionKey substituted\n");
                else
                    logf("sessionKey write failed %lu\n", GetLastError());
            } else {
                logf("sessionKey slot not found\n");
            }
            if (ek_rel != INT64_MIN) {
                if (WriteProcessMemory(proc, (LPVOID)(uintptr_t)((int64_t)hits[best] + ek_rel),
                                       dek, 32, &w))
                    logf("encryptionKey substituted\n");
                else
                    logf("encryptionKey write failed %lu\n", GetLastError());
            } else {
                logf("encryptionKey slot not found\n");
            }
        }
        if (compute_cn(ckd, g_sc, lc, cn_key, cn_out)) {
            logf("donor digest cn=%02x%02x%02x%02x\n",
                 cn_out[0], cn_out[1], cn_out[2], cn_out[3]);
            free(win);
            CloseHandle(proc);
            return 1;
        }
    }
    if (compute_cn(best_kd, g_sc, lc, cn_key, cn_out)) {
        logf("rewrite from client KeyData key=%s cn=%02x%02x%02x%02x\n",
             best_key >= 0 ? names[best_key] : "layout", cn_out[0], cn_out[1],
             cn_out[2], cn_out[3]);
        free(win);
        CloseHandle(proc);
        return 1;
    }
    free(win);
    CloseHandle(proc);
    return 0;
}

static int capture_donor(const uint8_t *lc)
{
    uint64_t hits[16];
    uint8_t win[0x800];
    DWORD pid = (g_pid_fixed && g_pid) ? g_pid : find_pid("WowCN.exe");
    if (!pid) pid = g_pid;
    if (!pid) { logf("capture: no pid\n"); return 0; }
    logf("capture: pid %lu\n", (unsigned long)pid);
    HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc) { logf("capture: OpenProcess %lu failed %lu\n", pid, GetLastError()); return 0; }
    int n = find_copies(proc, g_sc, hits, 16);
    logf("capture: serverChallenge copies %d\n", n);
    for (int h = 0; h < n; h++) {
        if (!read_window(proc, hits[h], win, sizeof win)) continue;
        if (memcmp(win + 0x400 - 0x20, lc, 32) != 0) continue;
        memcpy(g_donor_kd, win + 0x400 - 0x249, 64);
        logf("capture: keydata at %llx\n", (unsigned long long)(hits[h] - 0x249));
        CloseHandle(proc);
        return 1;
    }
    CloseHandle(proc);
    return 0;
}

static int send_all(SOCKET s, const uint8_t *d, size_t n)
{
    while (n) {
        int r = send(s, (const char *)d, (int)n, 0);
        if (r <= 0) return 0;
        d += r;
        n -= (size_t)r;
    }
    return 1;
}

static int is_auth_sig(const uint8_t *p, size_t n)
{
    // 12 zero bytes followed by 01 00 46 00
    static const uint8_t tail[4] = {0x01, 0x00, 0x46, 0x00};
    if (n < 16) return 0;
    for (int i = 0; i < 12; i++) if (p[i] != 0) return 0;
    return memcmp(p + 12, tail, 4) == 0;
}

static int g_wait_fresh = 0;
static const char *g_kdf = "donor_keydata.bin";
static const char *g_tkf = "donor_ticket.bin";
static int g_marker_delay = 0;

/* Reload the donor KeyData/ticket files.  In wait mode this is called only
 * after the client has connected and produced its auth packet, so the donor
 * capture is as fresh as possible (the CN world server rejects tickets that
 * are more than roughly half a minute old or that belong to a superseded
 * Battle.net session). */
static int load_donor_files(void)
{
    FILE *f = fopen(g_kdf, "rb");
    int have_kd = 0;
    if (f) {
        size_t n = fread(g_donor_kd, 1, sizeof g_donor_kd, f);
        fclose(f);
        have_kd = (n == 64);
    }
    uint32_t tl = 0;
    f = fopen(g_tkf, "rb");
    if (f) {
        size_t n = fread(g_donor_ticket, 1, sizeof g_donor_ticket, f);
        fclose(f);
        if (n >= 16) tl = (uint32_t)n;
    }
    g_donor_ticket_len = tl;
    g_have_donor = (have_kd && tl >= 16);
    logf("donor loaded kd=%d ticket=%u have=%d\n", have_kd, tl, g_have_donor);
    return g_have_donor;
}

static void wait_for_donor_marker(void)
{
    logf("auth packet held; waiting for donor_go.txt\n");
    for (int i = 0; i < 1200; i++) {
        FILE *g = fopen("donor_go.txt", "rb");
        if (g) { fclose(g); break; }
        Sleep(100);
    }
    remove("donor_go.txt");
    for (int i = 0; i < g_marker_delay; i++) Sleep(1000);
    load_donor_files();
}

static void handle_conn(SOCKET c, const char *up_ip, int up_port)
{
    struct sockaddr_in sin;
    SOCKET u;
    // connect upstream
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons((unsigned short)up_port);
    inet_pton(AF_INET, up_ip, &sin.sin_addr);
    u = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (u == INVALID_SOCKET || connect(u, (struct sockaddr *)&sin, sizeof sin) != 0) {
        logf("upstream connect %s:%d failed %d\n", up_ip, up_port, WSAGetLastError());
        closesocket(c);
        if (u != INVALID_SOCKET) closesocket(u);
        return;
    }
    logf("accepted, upstream connected\n");
    uint8_t *cbuf = (uint8_t *)malloc(1 << 20);
    size_t clen = 0;
    int held = 0;
    uint8_t tmp[65536];
    for (;;) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(c, &rd);
        if (!held) FD_SET(u, &rd);
        int s = select(0, &rd, NULL, NULL, NULL);
        if (s <= 0) break;
        if (!held && FD_ISSET(u, &rd)) {
            int r = recv(u, (char *)tmp, sizeof tmp, 0);
            if (r <= 0) break;
            // SMSG_AUTH_CHALLENGE: 85 bytes, size 0x45, serverChallenge at +52.
            if (!g_have_sc && r >= 85 && tmp[0] == 0x45 && tmp[1] == 0 && tmp[2] == 0 && tmp[3] == 0) {
                memcpy(g_sc, tmp + 52, 32);
                g_have_sc = 1;
                logf("serverChallenge=%02x%02x%02x%02x%02x%02x%02x%02x\n",
                     g_sc[0], g_sc[1], g_sc[2], g_sc[3], g_sc[4], g_sc[5], g_sc[6], g_sc[7]);
            }
            if (!send_all(c, tmp, (size_t)r)) break;
        }
        if (FD_ISSET(c, &rd)) {
            int r = recv(c, (char *)tmp, sizeof tmp, 0);
            if (r <= 0) break;
            if (held) { if (!send_all(u, tmp, (size_t)r)) break; continue; }
            // look for the auth signature in this chunk
            int found = -1;
            for (int i = 0; i + 16 <= r; i++) {
                if (is_auth_sig(tmp + i, (size_t)(r - i))) { found = i; break; }
            }
            if (found < 0) {
                if (!send_all(u, tmp, (size_t)r)) break;
                continue;
            }
            // forward the prefix, then hold from the packet base (sig - 4)
            int base = found - 4;
            if (base < 0) base = 0;
            if (!send_all(u, tmp, (size_t)base)) break;
            memcpy(cbuf, tmp + base, (size_t)(r - base));
            clen = (size_t)(r - base);
            // packet total = 16 + size at +0
            while (clen < 16) {
                int k = recv(c, (char *)cbuf + clen, (int)(sizeof tmp), 0);
                if (k <= 0) break;
                clen += (size_t)k;
            }
            uint32_t pkt = 0;
            if (clen >= 4) pkt = (uint32_t)cbuf[0] | ((uint32_t)cbuf[1] << 8);
            size_t total = 16 + pkt;
            if (total < 0x60 || total > 8192) { logf("odd auth size %u\n", pkt); total = clen; }
            while (clen < total) {
                int k = recv(c, (char *)cbuf + clen, (int)(total - clen), 0);
                if (k <= 0) break;
                clen += (size_t)k;
            }
            logf("auth packet %zu bytes (size field %u)\n", clen, pkt);
            if (g_wait_fresh) {
                g_wait_fresh = 0;
                wait_for_donor_marker();
            }
            if (clen >= 0x60) {
                uint8_t lc[32], dg[24], cn[24];
                memcpy(lc, cbuf + 0x28, 32);
                memcpy(dg, cbuf + 0x48, 24);
                loghex("lc_full=", lc, 32); loghex("digest_full=", dg, 24);
                if (g_donor_capture) {
                    FILE *f = fopen("donor_auth.bin", "wb");
                    if (f) { fwrite(cbuf, 1, clen, f); fclose(f); }
                    if (capture_donor(lc)) {
                        f = fopen("donor_keydata.bin", "wb");
                        if (f) { fwrite(g_donor_kd, 1, 64, f); fclose(f); }
                        logf("donor captured auth=%zu\n", clen);
                    } else {
                        logf("donor capture failed (auth saved)\n");
                    }
                    free(cbuf);
                    closesocket(c);
                    closesocket(u);
                    return;
                }
                if (recover(lc, dg, KEY_5FCC, cn)) {
                    memcpy(cbuf + 0x48, cn, 24);
                    if (g_have_donor && g_donor_ticket_len >= 16) {
                        uint32_t nt = g_donor_ticket_len;
                        size_t newtotal = 0x65 + (size_t)nt;
                        if (newtotal <= (1u << 20)) {
                            uint32_t sz = (uint32_t)(newtotal - 16);
                            memcpy(cbuf, &sz, 4);
                            memcpy(cbuf + 0x61, &nt, 4);
                            memcpy(cbuf + 0x65, g_donor_ticket, nt);
                            clen = newtotal;
                            logf("donor ticket installed len=%u total=%zu\n", nt, clen);
                        }
                    }
                    g_done = 1;
                    logf("digest rewritten\n");
                } else {
                    logf("digest NOT rewritten (no matching keydata/sc)\n");
                }
            }
            if (!send_all(u, cbuf, clen)) break;
            held = 0;
            clen = 0;
        }
    }
    logf("connection closed\n");
    free(cbuf);
    closesocket(c);
    closesocket(u);
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    if (argc < 5) {
        fprintf(stderr, "usage: %s <listen_ip> <listen_port> <upstream_ip> <upstream_port> [pid]\n", argv[0]);
        return 2;
    }
    g_log = fopen("wowrelay.log", "a");
    if (!g_log) g_log = stderr;
    if (argc > 5) { g_pid = (DWORD)strtoul(argv[5], NULL, 10); g_pid_fixed = 1; }
    {
        int have_kd = 0;
        if (argc > 6) {
            FILE *f = fopen(argv[6], "rb");
            if (f) {
                size_t n = fread(g_donor_kd, 1, sizeof g_donor_kd, f);
                fclose(f);
                have_kd = (n == 64);
                logf("donor keydata %zu bytes%s\n", n, have_kd ? "" : " (bad size)");
            } else logf("donor keydata open failed\n");
        }
        if (argc > 7) {
            FILE *f = fopen(argv[7], "rb");
            if (f) {
                size_t n = fread(g_donor_ticket, 1, sizeof g_donor_ticket, f);
                fclose(f);
                if (n >= 16) g_donor_ticket_len = (uint32_t)n;
                if (have_kd && g_donor_ticket_len >= 16) g_have_donor = 1;
                logf("donor ticket %zu bytes (have=%d)\n", n, g_have_donor);
            } else logf("donor ticket open failed\n");
        }
    }
    if (argc > 8 && strcmp(argv[8], "donor") == 0) {
        g_donor_capture = 1;
        logf("donor capture mode\n");
    }
    WSAStartup(MAKEWORD(2, 2), &wsa);
    if (BCryptOpenAlgorithmProvider(&g_sha, BCRYPT_SHA512_ALGORITHM, NULL, 0) < 0 ||
        BCryptOpenAlgorithmProvider(&g_hmac, BCRYPT_SHA512_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0) {
        logf("bcrypt init failed\n");
        return 1;
    }
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons((unsigned short)atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &sin.sin_addr);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    if (bind(srv, (struct sockaddr *)&sin, sizeof sin) != 0) {
        logf("bind %s:%s failed %d\n", argv[1], argv[2], WSAGetLastError());
        return 1;
    }
    listen(srv, 8);
    logf("listening %s:%s -> %s:%s\n", argv[1], argv[2], argv[3], argv[4]);
    if (argc > 6) g_kdf = argv[6];
    if (argc > 7) g_tkf = argv[7];
    if (argc > 8 && strcmp(argv[8], "wait") == 0) g_wait_fresh = 1;
    if (argc > 9) g_marker_delay = atoi(argv[9]);
    for (;;) {
        SOCKET c = accept(srv, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        handle_conn(c, argv[3], atoi(argv[4]));
    }
}
