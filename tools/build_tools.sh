#!/bin/sh
# Build the Wine-side diagnostic tools. These are not needed for wowlaunch.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT/tools"

CC=${CC:-gcc}

echo "building authdump.so"
$CC -shared -fPIC -O2 -pthread -o authdump.so authdump.c -ldl -lcrypto

echo "building gtls_pid.so"
if pkg-config --exists gnutls 2>/dev/null; then
    $CC -shared -fPIC -O2 -pthread -o gtls_pid.so gtls_pid.c -ldl $(pkg-config --libs gnutls) $(pkg-config --cflags gnutls)
else
    echo "skip gtls_pid.so: gnutls not found" >&2
fi

echo "building proofcalc"
$CC -O3 -o proofcalc proofcalc.c -lcrypto

echo "building keyfind"
$CC -O3 -pthread -o keyfind keyfind.c -lcrypto

echo "building keyfind_dump"
$CC -O3 -pthread -o keyfind_dump keyfind_dump.c -lcrypto
