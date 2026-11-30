"""Find function names for 4-byte selectors that no signature database knows (dictionary search).

usage: python3 -I selector_search.py --target 0x28f3a2e1:'{}()' --target 0xcf6b4ce9:'{}(uint8)' \\
           --words words_solidity.txt [--words more.txt] [--prefixes set,get,update,...] [--pairs-top 1500] [--curated]

Each --target is SELECTOR:TEMPLATE, "{}" is replaced by a candidate name (so the argument types must be
guessed or taken from evmole / the ABI decoder in the bytecode). Candidates tried per word w:
  w, lower, Capitalised, wX (suffix digits 0-9), prefix+W for each prefix, and w1+W2 camelCase pairs from the top N words.
--curated treats --words as a small vocabulary and tries UPPER, snake_case, camelCase 2- and 3-word combos.
A 4-byte hit is NOT proof (2^32 space, collisions are cheap): any colliding name compiles to the same
bytecode, so prefer the most natural hit and check all selectors of a contract agree on style.
Targets that share a TEMPLATE cost one hash per candidate together (16 selectors with the same tail = 1 hash, not 16).
Speed: with pycryptodome about 0.5M hashes/s, without it a pure-Python keccak (about 20k/s, fine for a few thousand
words); a loud warning says which one runs. Under `python3 -I` a `pip install --user` copy is NOT seen (vm_setup.sh
installs it system-wide). For anything bigger use selector_words_simd.c / selector_brute_simd.c.
Exit 0 if any hit, else 1.
"""

from __future__ import annotations

import argparse
import importlib.util
import itertools
import sys
from pathlib import Path


def load_evmkit():
    spec = importlib.util.spec_from_file_location("evmkit", Path(__file__).resolve().parent / "evmkit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load_evmkit()

DEFAULT_PREFIXES = [
    "set", "get", "update", "change", "is", "has", "add", "remove", "withdraw", "deposit", "claim", "mint", "burn",
    "transfer", "toggle", "enable", "disable", "check", "calc", "compute", "new", "init", "reset", "store", "save",
    "load", "read", "write", "pay", "send", "get_", "set_",
]


def read_words(paths: list[str]) -> list[str]:
    words: list[str] = []
    seen: set[str] = set()
    for p in paths:
        for line in Path(p).read_text(errors="ignore").splitlines():
            w = line.strip()
            if w and w.isascii() and w.replace("_", "").isalnum() and w not in seen:
                seen.add(w)
                words.append(w)
    return words


def curated_candidates(words: list[str], prefixes: list[str]):
    """Small hand-picked vocabulary: UPPER, snake_case, camelCase 2- and 3-word combos, prefix+words."""
    ws = [w for w in words if w.isalpha()]
    for w in words:
        yield w.upper()
    for a, b in itertools.product(ws, repeat=2):
        yield a + "_" + b
        yield (a + "_" + b).upper()
        yield a.lower() + b.capitalize()
    for p in prefixes:
        for a in ws:
            for b in ws:
                yield p + a.capitalize() + b.capitalize()
    for a, b, c in itertools.product(ws, repeat=3):
        yield a.lower() + b.capitalize() + c.capitalize()


def candidates(words: list[str], prefixes: list[str], pairs_top: int):
    for w in words:
        yield from dict.fromkeys((w, w.lower(), w.capitalize()))  # each case form once
        for d in "0123456789":
            yield f"{w}{d}"
        for p in prefixes:
            yield p + w[:1].upper() + w[1:]
    top = [w for w in words if w.isalpha() and 2 < len(w) < 10][:pairs_top]
    for a, b in itertools.permutations(top, 2):
        yield a.lower() + b.capitalize()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", action="append", required=True, help="0xSELECTOR:TEMPLATE e.g. 0xcf6b4ce9:'{}(uint8)'")
    ap.add_argument("--words", action="append", required=True)
    ap.add_argument("--prefixes", default=",".join(DEFAULT_PREFIXES))
    ap.add_argument("--pairs-top", type=int, default=1500)
    ap.add_argument("--curated", action="store_true", help="--words is a small vocabulary: try 2-3 word combos")
    a = ap.parse_args()

    K.warn_slow_keccak()
    # group by template (like selector_brute groups by suffix): one keccak per distinct template per candidate,
    # however many selectors share that template
    by_tpl: dict[str, set[int]] = {}
    for t in a.target:
        s, tpl = t.split(":", 1)
        by_tpl.setdefault(tpl, set()).add(int(s, 16))
    words = read_words(a.words)
    prefixes = [p for p in a.prefixes.split(",") if p]
    found = 0
    n = 0
    gen = curated_candidates(words, prefixes) if a.curated else candidates(words, prefixes, a.pairs_top)
    for name in gen:
        for tpl, sels in by_tpl.items():
            sig = tpl.replace("{}", name)
            n += 1
            s = K.selector_of(sig)
            if s in sels:
                print(f"HIT 0x{s:08x} {sig}", flush=True)
                found += 1
    print(f"tried {n} signatures, {found} hits", file=sys.stderr)
    return 0 if found else 1


if __name__ == "__main__":
    raise SystemExit(main())
