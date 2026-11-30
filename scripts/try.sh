#!/bin/bash
# Quick loop step: compile ONE cell of ONE source and opdiff it against the deployed runtime.
#
# usage: try.sh WORKDIR SOURCE.sol RUNS [MAXHUNKS] [extra opdiff args...]
#   WORKDIR  holds runtime.hex, creation.noargs.hex (optional) and the solc binary (WORKDIR/solc, or $SOLC)
#   SOURCE   path of the source, relative to WORKDIR or absolute
#   RUNS     optimizer runs (ignored when OPT=off)
# env: CONTRACT (default Target), OPT (on|off, default on), VIAIR (true|false, default true), EVM (default shanghai),
#      IMM (comma list of 32-byte hex immutable values seen in the deployed code, zeroed by value so a shifted layout aligns),
#      KIT (scripts dir, default: the directory of this script)
#      BASE (solc --base-path, for imports), LIBS (JSON {"LibName":"0xaddr"} to link external libraries)
set -euo pipefail

if [ "$#" -lt 3 ]; then
	echo "usage: try.sh WORKDIR SOURCE.sol RUNS [MAXHUNKS] [extra opdiff args...]" >&2
	exit 2
fi
WORK=$1
SRC=$2
RUNS=$3
MH=${4:-6}
shift $(($# < 4 ? $# : 4)) # what is left goes to opdiff

KIT=${KIT:-$(cd "$(dirname "$0")" && pwd)}
SOLC=${SOLC:-$WORK/solc}
OUT=$WORK/o_$RUNS
CREATION=()
[ -f "$WORK/creation.noargs.hex" ] && CREATION=(--creation "$WORK/creation.noargs.hex")
IMMARG=()
[ -n "${IMM:-}" ] && IMMARG=(--target-imm "$IMM")

python3 -I "$KIT/grid_compile.py" --source "$SRC" --contract "${CONTRACT:-Target}" --solc "$SOLC" \
	--runtime "$WORK/runtime.hex" ${CREATION[@]+"${CREATION[@]}"} --out "$OUT" --optimizer "${OPT:-on}" \
	${BASE:+--base-path "$BASE"} ${LIBS:+--libraries "$LIBS"} --via-ir "${VIAIR:-true}" --evm "${EVM:-shanghai}" --runs "$RUNS" --top 3 2>&1 | head -3 || true
python3 -I "$KIT/opdiff.py" --target "$WORK/runtime.hex" --candidate "$OUT/best.runtime.hex" \
	--immutables "$OUT/best.immutables.json" --max-hunks "$MH" ${IMMARG[@]+"${IMMARG[@]}"} "$@"
