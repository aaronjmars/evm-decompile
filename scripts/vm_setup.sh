#!/bin/bash
# Run INSIDE the sandbox (Debian, user "user"): install the exact solc, Foundry (release tarball, sha256 checked),
# pycryptodome (fast keccak) and build selector_brute. No API keys are needed or used here.
#
# usage: vm_setup.sh SOLC_VERSION [FOUNDRY_VERSION] [KIT_DIR] [WORKDIR]
#   SOLC_VERSION     0.8.33 or the long form 0.8.33+commit.64118f21 (from the CBOR metadata of the target)
#   FOUNDRY_VERSION  default 1.9.0 (never curl | bash: the auto-mode classifier blocks it)
#   KIT_DIR          where the scripts were unpacked (default ~/w/kit)
#   WORKDIR          default ~/w ; gets WORKDIR/solc and WORKDIR/selector_brute
set -euo pipefail

SOLC_VERSION=${1:?usage: vm_setup.sh SOLC_VERSION [FOUNDRY_VERSION] [KIT_DIR] [WORKDIR]}
FOUNDRY_VERSION=${2:-1.9.0}
WORK=${4:-$HOME/w}
KIT=${3:-$WORK/kit}
mkdir -p "$WORK"

# 1. solc: static binary from binaries.soliditylang.org, sha256 from the same list
LIST=$(mktemp)
curl -fsSL "https://binaries.soliditylang.org/linux-amd64/list.json" -o "$LIST"
read -r SOLC_PATH SOLC_SHA <<<"$(
	python3 -I - "$LIST" "$SOLC_VERSION" <<'EOF'
import json, sys

builds = json.load(open(sys.argv[1]))["builds"]
want = sys.argv[2]
hit = [b for b in builds if b["longVersion"] == want or (b["version"] == want and not b.get("prerelease"))]
if not hit:
    sys.exit("solc version not found in list.json: " + want)
b = hit[-1]
print(b["path"], b["sha256"].removeprefix("0x"))
EOF
)"
rm -f "$LIST"
curl -fsSL "https://binaries.soliditylang.org/linux-amd64/$SOLC_PATH" -o "$WORK/solc"
echo "$SOLC_SHA  $WORK/solc" | sha256sum -c -
chmod +x "$WORK/solc"
"$WORK/solc" --version | tail -1

# 2. Foundry from the release tarball, checked against the published .sha256
if ! command -v forge >/dev/null 2>&1 && [ ! -x "$HOME/.foundry/bin/forge" ]; then
	BASE="https://github.com/foundry-rs/foundry/releases/download/v${FOUNDRY_VERSION}"
	TMP=$(mktemp -d)
	curl -fsSL "$BASE/foundry_v${FOUNDRY_VERSION}_linux_amd64.tar.gz" -o "$TMP/f.tar.gz"
	curl -fsSL "$BASE/foundry_v${FOUNDRY_VERSION}_linux_amd64.sha256" -o "$TMP/f.sha256"
	(cd "$TMP" && echo "$(cut -d' ' -f1 f.sha256)  f.tar.gz" | sha256sum -c -)
	mkdir -p "$HOME/.foundry/bin"
	tar -xzf "$TMP/f.tar.gz" -C "$HOME/.foundry/bin"
	rm -rf "$TMP"
fi
export PATH="$HOME/.foundry/bin:$PATH"
forge --version | head -1

# 3. optional: pycryptodome makes selector_search / event_search about 25x faster. System-wide on purpose: the kit runs
#    with `python3 -I`, which ignores the user site, so a `pip install --user` copy is silently not used.
if ! python3 -I -c 'import Crypto.Hash.keccak' 2>/dev/null; then
	sudo python3 -m pip install --quiet --break-system-packages pycryptodome 2>/dev/null ||
		sudo python3 -m pip install --quiet pycryptodome 2>/dev/null ||
		sudo apt-get install -y -qq python3-pycryptodome >/dev/null 2>&1 || true
fi
if python3 -I -c 'import Crypto.Hash.keccak' 2>/dev/null; then
	echo "pycryptodome: visible under python3 -I (fast keccak)"
else
	echo "WARNING: pycryptodome NOT visible under python3 -I: selector_search / event_search use the 20k/s fallback" >&2
fi

# 3b. ripgrep: subagents reach for rg in the sandbox
command -v rg >/dev/null 2>&1 || sudo apt-get install -y -qq ripgrep >/dev/null || echo "ripgrep not installed"

# 4. brute-force tool
if ! command -v cc >/dev/null 2>&1; then
	sudo apt-get install -y -qq gcc libc6-dev >/dev/null
fi
cc -O3 -march=native -o "$WORK/selector_brute" "$KIT/selector_brute.c"
# event names in no word list: glue identifier pieces, full 32-byte topic compare
cc -O3 -march=native -o "$WORK/event_brute" "$KIT/event_brute.c"
# SIMD keccak builds (same CLI; about 4.8x faster on an AVX-512 box): prefer them when the CPU has AVX-512 or AVX2
SIMD=""
if grep -qw avx512f /proc/cpuinfo 2>/dev/null; then
	SIMD="-mprefer-vector-width=512 -DLANES=8"
elif grep -qw avx2 /proc/cpuinfo 2>/dev/null; then
	SIMD="-DLANES=4"
fi
if [ -n "$SIMD" ]; then
	for t in selector_brute_simd selector_words_simd; do
		# shellcheck disable=SC2086 # SIMD holds several flags on purpose
		cc -O3 -march=native $SIMD -o "$WORK/$t" "$KIT/$t.c" || echo "$t build failed (use selector_brute)" >&2
	done
	echo "simd: built $WORK/selector_brute_simd and $WORK/selector_words_simd ($SIMD): prefer them over selector_brute"
fi
echo "ready: $WORK/solc $WORK/selector_brute $WORK/event_brute (forge in ~/.foundry/bin; add it to PATH)"
