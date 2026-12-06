#!/bin/sh
# Build wowlaunch and wowtoken for x86_64 and, if available, ARM64.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

FAST_IO=${FAST_IO:-"$HOME/libraries/fast_io/include"}
CFG_X64=${CFG_X64:-"$HOME/cfgs/x86_64-windows-msvc.cfg"}
CFG_ARM64=${CFG_ARM64:-"$HOME/cfgs/aarch64-windows-msvc.cfg"}
ARCHS=${ARCHS:-"x64 arm64"}

FLAGS="-fherbceptions -lherbceptions -fno-exceptions -fno-rtti
 -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident -flto=thin"
TOKEN_LIBS="-lcrypt32 -lshell32 -ladvapi32"

build_launcher() {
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

build_token() {
    cfg=$1
    out=$2
    if [ ! -f "$cfg" ]; then
        echo "skip $out: config not found: $cfg" >&2
        return 0
    fi
    echo "building $out"
    # shellcheck disable=SC2086
    clang++ $FLAGS --config="$cfg" -I"$FAST_IO" src/wowtoken.cc -o "$out" $TOKEN_LIBS
}

for arch in $ARCHS; do
    case "$arch" in
        x64|x86_64)
            build_launcher "$CFG_X64" wowlaunch.exe
            build_token "$CFG_X64" wowtoken.exe
            ;;
        arm64|aarch64)
            build_launcher "$CFG_ARM64" wowlaunch_arm64.exe
            build_token "$CFG_ARM64" wowtoken_arm64.exe
            ;;
        *)
            echo "unknown arch: $arch" >&2
            exit 2
            ;;
    esac
done
