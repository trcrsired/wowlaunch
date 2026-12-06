#!/usr/bin/env python3
"""Scan an authdump memory image for the key behind the 48-byte world-auth proof.

Usage:
    tools/analyze_auth.py [--dir /tmp/authtrace] [--window BYTES] [--full]
                          [--exhaustive] [--align N]

Reads auth.bin / challenge.bin / auth_mem.bin produced by authdump.so, parses
the CMSG_AUTH_SESSION frame (type 1, opcode 0x46), extracts the 8-byte client
seed, the 48-byte proof and the ticket, then looks in the dumped memory for a
key that reproduces the proof.

Fast mode (default) tries HMAC-SHA384 with 32/16-byte keys over
challenge / challenge[4:] / clientseed+challenge.  --exhaustive also tries
SHA-384 constructions, 48/64-byte keys and more message layouts.
"""

import argparse
import hashlib
import hmac
import os
import struct
import sys


def u32(b, o=0):
    return struct.unpack_from("<I", b, o)[0]


def parse_auth(path):
    d = open(path, "rb").read()
    size = u32(d, 0)
    body = d[16:16 + size]
    typ, op = struct.unpack_from("<HH", body, 0)
    if (typ, op) != (1, 0x46):
        print(f"warning: type/op {typ}/{op:#x}, expected 1/0x46", file=sys.stderr)
    pay = body[4:]
    seed = pay[20:28]
    proof = pay[28:76]
    tlen = u32(pay, 77)
    ticket = pay[81:81 + tlen]
    return seed, proof, ticket


def parse_challenge(path):
    d = open(path, "rb").read()
    size = u32(d, 0)
    body = d[16:16 + size]
    typ, op = struct.unpack_from("<HH", body, 0)
    if (typ, op) != (0, 0x4E):
        print(f"warning: challenge type/op {typ}/{op:#x}", file=sys.stderr)
    return body[4:]


def parse_mem(path):
    with open(path, "rb") as f:
        while True:
            hdr = f.read(24)
            if len(hdr) < 24:
                break
            addr, ln, nl = struct.unpack("<QQQ", hdr)
            name = f.read(nl).decode("latin1", "replace")
            data = f.read(ln)
            yield addr, name, data


def fast_scan(buf, base, msgs, proof, align=4, key_lens=(32, 16)):
    n = len(buf)
    for off in range(0, n - 64, align):
        for kl in key_lens:
            k = buf[off:off + kl]
            for mn, m in msgs.items():
                if hmac.new(k, m, hashlib.sha384).digest() == proof:
                    return base + off, kl, ("hmac-sha384", mn), k
    return None


def exhaustive_scan(buf, base, msgs, proof, align=1):
    n = len(buf)
    for off in range(0, n - 64, align):
        for kl in (16, 32, 48, 64):
            k = buf[off:off + kl]
            for mn, m in msgs.items():
                if hmac.new(k, m, hashlib.sha384).digest() == proof:
                    return base + off, kl, ("hmac-sha384", mn), k
                if hashlib.sha384(k + m).digest() == proof:
                    return base + off, kl, ("sha384(k+m)", mn), k
                if hashlib.sha384(m + k).digest() == proof:
                    return base + off, kl, ("sha384(m+k)", mn), k
                if hashlib.sha512(k + m).digest()[:48] == proof:
                    return base + off, kl, ("sha512(k+m)[:48]", mn), k
                if hmac.new(k, m, hashlib.sha512).digest()[:48] == proof:
                    return base + off, kl, ("hmac-sha512[:48]", mn), k
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="/tmp/authtrace")
    ap.add_argument("--window", type=int, default=1 << 20)
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--exhaustive", action="store_true")
    ap.add_argument("--align", type=int, default=4)
    args = ap.parse_args()

    d = args.dir
    seed, proof, ticket = parse_auth(os.path.join(d, "auth.bin"))
    chal = parse_challenge(os.path.join(d, "challenge.bin"))

    fast_msgs = {
        "challenge": chal,
        "challenge4": chal[4:],
        "clientseed+challenge": seed + chal,
        "challenge+clientseed": chal + seed,
        "challenge32": chal[:32],
    }
    all_msgs = dict(fast_msgs)
    all_msgs.update({
        "ticket": ticket,
        "challenge+ticket": chal + ticket,
        "ticket+challenge": ticket + chal,
        "challenge4_36": chal[4:36],
    })

    print(f"client seed : {seed.hex()}")
    print(f"challenge   : {chal.hex()}")
    print(f"proof       : {proof.hex()}")
    print(f"ticket      : {len(ticket)} bytes")

    mempath = os.path.join(d, "auth_mem.bin")
    if not os.path.exists(mempath):
        print("no auth_mem.bin (set AUTHD_MEM=1)", file=sys.stderr)
        return 1

    records = list(parse_mem(mempath))
    total = sum(len(x[2]) for x in records)
    print(f"memory dump : {len(records)} regions, {total/1048576:.1f} MiB")

    hits = []
    for addr, name, data in records:
        i = 0
        while True:
            j = data.find(proof, i)
            if j < 0:
                break
            hits.append((addr, name, data, j))
            i = j + 1
    print(f"proof found in memory at {len(hits)} place(s)")
    for addr, name, data, j in hits[:6]:
        print(f"  {addr+j:#x} ({name or 'anon'})")

    # 1) window around the proof
    for addr, name, data, j in hits:
        lo = max(0, j - args.window // 2)
        hi = min(len(data), j + args.window // 2)
        fn = exhaustive_scan if args.exhaustive else fast_scan
        r = fn(data[lo:hi], addr + lo, all_msgs if args.exhaustive else fast_msgs,
               proof, args.align)
        if r:
            off, kl, how, key = r
            print(f"\n*** KEY FOUND at {off:#x} len={kl}: {how}")
            print("    key =", key.hex())
            return 0

    # 2) full dump
    if args.full or not hits:
        print("full scan...")
        for addr, name, data in records:
            if len(data) < 64:
                continue
            fn = exhaustive_scan if args.exhaustive else fast_scan
            r = fn(data, addr, all_msgs if args.exhaustive else fast_msgs, proof, args.align)
            if r:
                off, kl, how, key = r
                print(f"\n*** KEY FOUND at {off:#x} len={kl}: {how}")
                print("    key =", key.hex())
                return 0

    print("\nno key found")
    return 1


if __name__ == "__main__":
    sys.exit(main())
