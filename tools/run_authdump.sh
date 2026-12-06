#!/bin/bash
# run_authdump.sh - run the launcher under the authdump probe.
#
#   ./run_authdump.sh --version 71319 /path/to/_retail_ --region CN
#   ./run_authdump.sh --config tools/authdump-71319.cfg /path/to/_retail_ ...
#   ./run_authdump.sh /path/to/_retail_ --region CN --global-on-cn
#   ./run_authdump.sh /path/to/_retail_ --region CN            # CN reference
#
# Version-specific keys/seed are read from tools/authdump-<version>.cfg (or
# the file given by --config).  No recompile is needed for a new build.
#
# Environment:
#   AUTHD_OUT   output directory (default /tmp/opencode/authdump)
#   AUTHD_MEM   1=dump memory (default 1)
#   AUTHD_U64   1=force the auth-session u64 to 1 (default 1)
#   WINE        wine binary (default: wine on PATH)
#   DISPLAY, XAUTHORITY ... passed through
#
# After the run:
#   tools/analyze_auth.py --dir "$AUTHD_OUT" --full   # pure-python
#   tools/authscan       "$AUTHD_OUT" 4               # fast C scan
set -u

here="$(cd "$(dirname "$0")" && pwd)"
config=""
version=""
while [ $# -gt 0 ]; do
    case "$1" in
        --config)
            [ $# -ge 2 ] || { echo "missing value for --config" >&2; exit 2; }
            config="$2"; shift 2 ;;
        --version)
            [ $# -ge 2 ] || { echo "missing value for --version" >&2; exit 2; }
            version="$2"; shift 2 ;;
        *)
            break ;;
    esac
done
if [ $# -lt 1 ]; then
    echo "usage: $0 [--config FILE | --version BUILD] <gamedir> [launcher args...]" >&2
    exit 2
fi
gamedir="$1"; shift

if [ -n "$config" ]; then
    export AUTHD_CONFIG="$config"
fi
if [ -n "$version" ]; then
    export AUTHD_VERSION="$version"
fi

: "${AUTHD_OUT:=/tmp/opencode/authdump}"
export AUTHD_OUT
export AUTHD_MEM="${AUTHD_MEM:-1}"
export AUTHD_U64="${AUTHD_U64:-1}"
export LD_PRELOAD="$here/authdump.so"

mkdir -p "$AUTHD_OUT"

WINE_BIN="${WINE:-wine}"
echo "authdump: out=$AUTHD_OUT mem=$AUTHD_MEM u64=$AUTHD_U64" >&2
echo "authdump: $WINE_BIN ./wowlaunch.exe $*" >&2

cd "$gamedir" || exit 1
exec "$WINE_BIN" ./wowlaunch.exe "$@"
