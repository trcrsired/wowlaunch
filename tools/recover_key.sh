#!/bin/sh
# recover_key.sh - recover a per-build world-auth key from an authdump run.
#
# This is the offline half of docs/KEY_RECOVERY.md.  Given a capture produced
# by tools/capture_key.sh (or by authdump directly with AUTHD_SIG=1,
# AUTHD_SIGALL=1 and AUTHD_SIGFAST=0), it searches the saved stacks/pages for
# the 16-byte key that reproduces the digest in auth.bin.
#
# Usage:
#   ./recover_key.sh [--config FILE | --version BUILD] [--image FILE]
#                    [--field cn_key|global_key] [--digest-offset N]
#                    [--step N] [--update-config] <dumpdir>
#
# The capture must contain:
#   auth.bin          original CMSG_AUTH_SESSION packet (digest at +72)
#   conn_keydata.bin  KeyData[64] from the connection object
#   conn_lc.bin       localChallenge[32]
#   conn_sc.bin       serverChallenge[32]
# and one of:
#   sigstack_*.bin    full per-sample dumps (preferred; 64-byte header)
#   sigstream.bin     fast rip+rsp+page stream (16-byte record header)
#   all.bin           concatenated stack samples
#   stackmem.bin      auth-thread stack at send (16-byte header) - usually
#                     does NOT contain the key, because the proof is already
#                     finished by then
#   auth_mem.bin      full writable-memory dump at send - same caveat
#
# The AuthCheckSeed is read from the config.  It has been constant across
# 12.1.7.71263 and 12.1.7.71319; see docs/KEY_RECOVERY.md.
#
# Always searches at byte granularity by default.  keyfind used to split the
# image into per-thread chunks and scan start + k*step, so step=8 silently
# missed keys depending on the chunk start; keyfind now aligns chunks, but a
# 16-byte key is not guaranteed to be aligned anyway.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
config=""
version=""
image=""
field="cn_key"
doff=72
step=1
update=0
seed=""

while [ $# -gt 0 ]; do
    case "$1" in
        --config) [ $# -ge 2 ] || { echo "missing value for --config" >&2; exit 2; }; config=$2; shift 2 ;;
        --version) [ $# -ge 2 ] || { echo "missing value for --version" >&2; exit 2; }; version=$2; shift 2 ;;
        --image) [ $# -ge 2 ] || { echo "missing value for --image" >&2; exit 2; }; image=$2; shift 2 ;;
        --field) [ $# -ge 2 ] || { echo "missing value for --field" >&2; exit 2; }; field=$2; shift 2 ;;
        --digest-offset) [ $# -ge 2 ] || { echo "missing value for --digest-offset" >&2; exit 2; }; doff=$2; shift 2 ;;
        --step) [ $# -ge 2 ] || { echo "missing value for --step" >&2; exit 2; }; step=$2; shift 2 ;;
        --seed) [ $# -ge 2 ] || { echo "missing value for --seed" >&2; exit 2; }; seed=$2; shift 2 ;;
        --update-config) update=1; shift ;;
        -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
        --) shift; break ;;
        -*) echo "unknown option: $1" >&2; exit 2 ;;
        *) break ;;
    esac
done
[ $# -eq 1 ] || { echo "usage: $0 [--config FILE | --version BUILD] [--image FILE] [--field cn_key|global_key] <dumpdir>" >&2; exit 2; }
out=$1

case "$field" in
    cn_key|global_key) ;;
    *) echo "--field must be cn_key or global_key" >&2; exit 2 ;;
esac

if [ -z "$config" ] && [ -n "$version" ]; then
    for p in "$here/authdump-$version.cfg" "authdump-$version.cfg" "$out/authdump-$version.cfg"; do
        if [ -f "$p" ]; then config=$p; break; fi
    done
fi
if [ -n "$config" ]; then
    [ -f "$config" ] || { echo "config file not found: $config" >&2; exit 2; }
else
    # No config is fine when the seed is supplied explicitly.
    [ -n "$seed" ] || { echo "no --config/--version and no --seed" >&2; exit 2; }
fi

for f in auth.bin conn_keydata.bin conn_lc.bin conn_sc.bin; do
    [ -f "$out/$f" ] || { echo "missing $out/$f" >&2; exit 1; }
done

if [ -z "$seed" ] && [ -n "$config" ]; then
    seed=$(sed -n 's/^[[:space:]]*auth_check_seed[[:space:]]*=[[:space:]]*//p' "$config" | head -n1 | tr -d ' \t\r\n')
fi
[ -n "$seed" ] || { echo "no auth_check_seed in ${config:-<none>}; pass --seed" >&2; exit 1; }

hex() { xxd -p -c 100000 "$1" | tr -d '\n'; }
digest=$(dd if="$out/auth.bin" bs=1 skip="$doff" count=24 2>/dev/null | xxd -p -c 1000)
keydata=$(hex "$out/conn_keydata.bin")
lc=$(hex "$out/conn_lc.bin")
sc=$(hex "$out/conn_sc.bin")

echo "recover: config=${config:-<none>}" >&2
echo "recover: keydata=$keydata" >&2
echo "recover: lc=$lc" >&2
echo "recover: sc=$sc" >&2
echo "recover: digest@$doff=$digest" >&2
echo "recover: seed=$seed" >&2

# Build the list of candidate images.  A capture can contain both the fast
# sigstream and the full sigstack files; try each until one yields a key.
# sigstack_*.bin has a 64-byte header (8 x u64), not 24.  Stripping headers is
# only for size; a linear search would still work without it.
list="$out/recover-images.txt"
: > "$list"
if [ -n "$image" ]; then
    [ -f "$image" ] || { echo "image not found: $image" >&2; exit 1; }
    echo "$image" >> "$list"
else
    [ -s "$out/sigstream.bin" ] && echo "$out/sigstream.bin" >> "$list"
    if find "$out" -maxdepth 1 -name 'sigstack_*.bin' -print -quit | grep -q .; then
        catimg="$out/recover-sigstacks.img"
        : > "$catimg"
        # A full capture can contain 50k+ files; a shell glob blows the
        # argument limit, which is why the earlier recovery reported "no
        # sigstack files".  xargs chunks the list.  Do not strip the 64-byte
        # header: the key is inside the page, and a linear search does not care
        # about the inter-file headers.
        find "$out" -maxdepth 1 -name 'sigstack_*.bin' -print0 |
            xargs -0 -r cat >> "$catimg"
        echo "$catimg" >> "$list"
    fi
    [ -s "$out/all.bin" ] && echo "$out/all.bin" >> "$list"
    if [ -s "$out/stackmem.bin" ]; then
        smimg="$out/recover-stackmem.img"
        tail -c +17 "$out/stackmem.bin" > "$smimg"
        echo "$smimg" >> "$list"
    fi
    [ -s "$out/auth_mem.bin" ] && echo "$out/auth_mem.bin" >> "$list"
fi

[ -s "$list" ] || {
    echo "no sigstream.bin, sigstack_*.bin, all.bin, stackmem.bin, or auth_mem.bin in $out" >&2
    echo "hint: capture again with AUTHD_SIGALL=1 (tools/capture_key.sh)" >&2
    exit 1
}

key=""
found_img=""
while IFS= read -r img; do
    [ -s "$img" ] || continue
    echo "recover: trying $img ($(stat -c %s "$img") bytes), step=$step" >&2
    "$here/keyfind" "$img" "$keydata" "$lc" "$sc" "$seed" "$digest" "$step" | tee "$out/keyfind.out"
    key=$(sed -n 's/.*key=//p' "$out/keyfind.out" | head -n1)
    if [ -n "$key" ]; then found_img=$img; break; fi
done < "$list"

[ -n "$key" ] || {
    echo "recover: key not found in any candidate image" >&2
    echo "recover: if the capture is the global client, the proof may mask" >&2
    echo "recover: signals; see the deterministic hook section in docs/KEY_RECOVERY.md" >&2
    exit 1
}
echo "recover: image=$found_img" >&2
echo "recover: build key = $key" >&2

# A stack substitution run (AUTHD_STACKKEY=1) overwrites the real key with the
# configured CN key.  Do not record that as a recovered value.
cncfg=$(sed -n 's/^[[:space:]]*cn_key[[:space:]]*=[[:space:]]*//p' "$config" 2>/dev/null | head -n1 | tr -d ' \t\r\n' || true)
if [ "$field" != "cn_key" ] && [ -n "$cncfg" ] && [ "$key" = "$cncfg" ]; then
    echo "recover: WARNING: recovered key equals cn_key; this capture probably" >&2
    echo "recover: used AUTHD_STACKKEY and contains an injected value, not the" >&2
    echo "recover: client's real key.  Re-capture without AUTHD_STACKKEY." >&2
fi

if [ "$update" = 1 ] && [ -n "$config" ]; then
    cp "$config" "$config.bak.$$"
    tmpc="$config.tmp.$$"
    awk -v key="$key" -v field="$field" '
        BEGIN { done = 0 }
        $0 ~ "^[[:space:]]*" field "[[:space:]]*=" { print field "=" key; done = 1; next }
        { print }
        END { if (!done) print field "=" key }
    ' "$config" > "$tmpc"
    mv "$tmpc" "$config"
    echo "recover: updated $field in $config (backup $config.bak.$$)" >&2
fi
