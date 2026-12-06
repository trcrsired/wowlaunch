#!/bin/sh
# Build the Windows-native stack probe used to recover a per-build auth key.
# Unlike the Wine tools in build_tools.sh this one is a normal Windows binary
# built against fast_io, because it has to attach to the native client.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

FAST_IO=${FAST_IO:-"$HOME/libraries/fast_io/include"}
CFG=${CFG:-"$HOME/cfgs/aarch64-windows-msvc.cfg"}
CXX=${CXX:-clang++}

if [ ! -f "$CFG" ]; then
    echo "skip keyprobe: config not found: $CFG" >&2
    exit 0
fi

FLAGS="-fherbceptions -lherbceptions -fno-exceptions -fno-rtti
 -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident -flto=thin -O3 -march=native"

echo "building tools/keyprobe.exe"
# shellcheck disable=SC2086
$CXX $FLAGS --config="$CFG" -I"$FAST_IO" "$ROOT/tools/keyprobe.cc" -o "$ROOT/tools/keyprobe.exe"
