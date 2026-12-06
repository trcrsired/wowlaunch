#!/bin/bash
# parallel_scan.sh <authdump-dir> [ncores] [align] [keylen_csv]
set -u
TOOLS="/home/cqwrteur/toolchains_build/wow-portal-launcher/tools"
SRC="${1:?usage: $0 <authdump-dir> [ncores] [align] [keylen_csv]}"
N="${2:-12}"
ALIGN="${3:-8}"
KL="${4:-40}"
BASE="/tmp/opencode/split_$(basename "$SRC")"
rm -rf "$BASE"; mkdir -p "$BASE"

python3 - "$SRC" "$BASE" "$N" <<'PY'
import sys, struct, os
src, base, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
f = open(os.path.join(src, "auth_mem.bin"), "rb")
outs = []
for i in range(n):
    d = os.path.join(base, str(i)); os.makedirs(d, exist_ok=True)
    for fn in ("auth.bin", "challenge.bin"):
        try: os.symlink(os.path.join(src, fn), os.path.join(d, fn))
        except FileExistsError: pass
    outs.append(open(os.path.join(d, "auth_mem.bin"), "wb"))
i = 0
while True:
    h = f.read(24)
    if len(h) < 24: break
    addr, ln, nl = struct.unpack("<QQQ", h)
    nm = f.read(nl); data = f.read(ln)
    outs[i % n].write(h); outs[i % n].write(nm); outs[i % n].write(data)
    i += 1
for o in outs: o.close()
print(f"split {i} records into {n} chunks", file=sys.stderr)
PY

for i in $(seq 0 $((N-1))); do
    ( "$TOOLS/authscan_kdf" "$BASE/$i" "$ALIGN" "$KL" > "$BASE/$i.kdf" 2>&1 ) &
    ( "$TOOLS/authscan"     "$BASE/$i" "$ALIGN" "$KL" > "$BASE/$i.hmac" 2>&1 ) &
done
wait

echo "=== results ==="
grep -h 'KEY FOUND' "$BASE"/*.kdf "$BASE"/*.hmac 2>/dev/null
grep -h 'key =' "$BASE"/*.kdf "$BASE"/*.hmac 2>/dev/null | head
grep -h 'no key found' "$BASE"/*.kdf "$BASE"/*.hmac 2>/dev/null | head -2
