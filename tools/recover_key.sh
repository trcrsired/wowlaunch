#!/bin/sh
# recover_key.sh - recover the per-build world-auth key from an authdump run.
#
# Usage:
#   ./recover_key.sh [--config FILE | --version BUILD] [--update-config] <dumpdir>
#
# The authdump run must have saved:
#   auth.bin          original CMSG_AUTH_SESSION packet
#   auth_mem.bin      writable-memory dump (AUTHD_MEM=1)
#   conn_keydata.bin  KeyData[64] from the connection object
#   conn_lc.bin       localChallenge[32]
#   conn_sc.bin       serverChallenge[32]
#
# The AuthCheckSeed comes from the config file.  keyfind scans the memory dump
# for the 16-byte key that reproduces the packet digest.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
config=""
version=""
update=0
while [ $# -gt 0 ]; do
    case "$1" in
        --config)
            [ $# -ge 2 ] || { echo "missing value for --config" >&2; exit 2; }
            config=$2; shift 2 ;;
        --version)
            [ $# -ge 2 ] || { echo "missing value for --version" >&2; exit 2; }
            version=$2; shift 2 ;;
        --update-config)
            update=1; shift ;;
        *)
            break ;;
    esac
done
[ $# -eq 1 ] || { echo "usage: $0 [--config FILE | --version BUILD] [--update-config] <dumpdir>" >&2; exit 2; }
out=$1

if [ -z "$config" ] && [ -n "$version" ]; then
    for p in "$here/authdump-$version.cfg" "authdump-$version.cfg" "$out/authdump-$version.cfg"; do
        if [ -f "$p" ]; then config=$p; break; fi
    done
fi
[ -n "$config" ] && [ -f "$config" ] || { echo "config file not found" >&2; exit 2; }

for f in auth.bin conn_keydata.bin conn_lc.bin conn_sc.bin; do
    [ -f "$out/$f" ] || { echo "missing $out/$f" >&2; exit 1; }
done
if [ ! -f "$out/stackmem.bin" ] && [ ! -f "$out/auth_mem.bin" ] &&
   ! ls "$out"/sigstack_*.bin >/dev/null 2>&1; then
    echo "missing $out/sigstack_*.bin, $out/stackmem.bin, or $out/auth_mem.bin" >&2
    exit 1
fi

seed=$(sed -n 's/^[[:space:]]*auth_check_seed[[:space:]]*=[[:space:]]*//p' "$config" | head -n1 | tr -d ' \t\r\n')
[ -n "$seed" ] || { echo "no auth_check_seed in $config" >&2; exit 1; }

hex() { xxd -p -c 100000 "$1" | tr -d '\n'; }
digest=$(dd if="$out/auth.bin" bs=1 skip=72 count=24 2>/dev/null | xxd -p -c 1000)
keydata=$(hex "$out/conn_keydata.bin")
lc=$(hex "$out/conn_lc.bin")
sc=$(hex "$out/conn_sc.bin")

echo "recover: config=$config seed=$seed"
echo "recover: keydata=$keydata lc=$lc sc=$sc digest=$digest"

# Prefer the auth-thread stack dump: it is small and the build key is copied
# there just before the proof is computed.  stackmem.bin starts with a
# {address,length} header, so strip it.  Fall back to the full writable-memory
# dump.
image=""
if ls "$out"/sigstack_*.bin >/dev/null 2>&1; then
    image="$out/sigstacks.img"
    : > "$image"
    for f in "$out"/sigstack_*.bin; do
        tail -c +25 "$f" >> "$image"
    done
elif [ -f "$out/stackmem.bin" ]; then
    image="$out/stackmem.img"
    dd if="$out/stackmem.bin" of="$image" bs=1 skip=16 status=none 2>/dev/null ||
        tail -c +17 "$out/stackmem.bin" > "$image"
elif [ -f "$out/auth_mem.bin" ]; then
    image="$out/auth_mem.bin"
fi
[ -n "$image" ] || { echo "no stackmem.bin or auth_mem.bin in $out" >&2; exit 1; }
echo "recover: image=$image ($(stat -c %s "$image") bytes)"

"$here/keyfind" "$image" "$keydata" "$lc" "$sc" "$seed" "$digest" | tee "$out/keyfind.out"
key=$(sed -n 's/.*key=//p' "$out/keyfind.out" | head -n1)
[ -n "$key" ] || { echo "recover: key not found" >&2; exit 1; }
echo "recover: build key = $key"

if [ "$update" = 1 ]; then
    tmp="$config.tmp.$$"
    awk -v key="$key" '
        BEGIN { done = 0 }
        /^[[:space:]]*cn_key[[:space:]]*=/ { print "cn_key=" key; done = 1; next }
        { print }
        END { if (!done) print "cn_key=" key }
    ' "$config" > "$tmp"
    mv "$tmp" "$config"
    echo "recover: updated $config"
fi
