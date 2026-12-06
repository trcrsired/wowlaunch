#!/usr/bin/env python3
"""Parse authdump exec.bin (records of u64 addr, u64 len, raw bytes) and
disassemble around a runtime RVA.

Usage:
  unpack_analyze.py <exec.bin> [rva_hex]
"""
import struct, subprocess, sys, os

def load(path):
    d = open(path, 'rb').read()
    off = 0
    out = []
    while off + 16 <= len(d):
        addr, ln = struct.unpack_from('<QQ', d, off)
        off += 16
        if off + ln > len(d):
            ln = len(d) - off
        out.append((addr, d[off:off+ln]))
        off += ln
    return out

def main():
    path = sys.argv[1]
    rva = int(sys.argv[2], 16) if len(sys.argv) > 2 else None
    regs = load(path)
    for i, (addr, data) in enumerate(regs):
        mz = data[:2] == b'MZ'
        print(f"region {i}: addr={addr:#x} size={len(data)/1e6:.1f}MB mz={mz}")
    if rva is None:
        return
    # choose the region that has 'MZ' (image base), else the largest
    cand = [r for r in regs if r[1][:2] == b'MZ'] or [max(regs, key=lambda r: len(r[1]))]
    addr, data = cand[0]
    print(f"\nimage base {addr:#x}, target rva {rva:#x} -> offset {rva:#x}")
    if rva >= len(data):
        print("RVA out of range"); return
    win = data[max(0, rva-0x200): rva+0x200]
    tmp = '/tmp/opencode/_site.bin'
    open(tmp, 'wb').write(win)
    start = max(0, rva-0x200)
    print(subprocess.run(['objdump', '-D', '-b', 'binary', '-m', 'i386:x86-64',
                          '-M', 'att', f'--adjust-vma={addr+start:#x}', tmp],
                         capture_output=True, text=True).stdout)

if __name__ == '__main__':
    main()
