#!/bin/bash
# run_authdump.sh - run the launcher under the authdump probe.
#
#   ./run_authdump.sh /path/to/_retail_ --region CN --global-on-cn
#   ./run_authdump.sh /path/to/_retail_ --region CN            # CN reference
#
# Environment:
#   AUTHD_OUT   output directory (default /tmp/opencode/authdump)
#   AUTHD_MEM   1=dump memory (default 1)
#   AUTHD_U64   1=force the auth-session u64 to 1 (default 1)
#   WINE        wine binary (default: wine on PATH)
#   WINEPREFIX, DISPLAY, XAUTHORITY ... passed through
#
# After the run:
#   tools/analyze_auth.py --dir "$AUTHD_OUT" --full   # pure-python
#   tools/authscan       "$AUTHD_OUT" 4               # fast C scan
set -u

here="$(cd "$(dirname "$0")" && pwd)"
if [ $# -lt 1 ]; then
    echo "usage: $0 <gamedir> [launcher args...]" >&2
    exit 2
fi
gamedir="$1"; shift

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
