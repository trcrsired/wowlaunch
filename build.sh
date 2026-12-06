#!/bin/sh
# Build wowlaunch for x86_64 and, if available, ARM64.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

FAST_IO=${FAST_IO:-"$HOME/libraries/fast_io/include"}
CFG_X64=${CFG_X64:-"$HOME/cfgs/x86_64-windows-msvc.cfg"}
CFG_ARM64=${CFG_ARM64:-"$HOME/cfgs/aarch64-windows-msvc.cfg"}
ARCHS=${ARCHS:-"x64 arm64"}

FLAGS="-fherbceptions -lherbceptions -fno-exceptions -fno-rtti
 -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident -flto=thin"

build() {
    cfg=$1
    out=$2
    if [ ! -f "$cfg" ]; then
        echo "skip $out: config not found: $cfg" >&2
        return 0
    fi
    echo "building $out"
    # shellcheck disable=SC2086
    clang++ $FLAGS --config="$cfg" -I"$FAST_IO" src/main.cc -o "$out"
}

for arch in $ARCHS; do
    case "$arch" in
        x64|x86_64)
            build "$CFG_X64" wowlaunch.exe
            ;;
        arm64|aarch64)
            build "$CFG_ARM64" wowlaunch_arm64.exe
            ;;
        *)
            echo "unknown arch: $arch" >&2
            exit 2
            ;;
    esac
done
