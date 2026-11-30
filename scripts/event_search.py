"""Find an event name for a full 32-byte topic0 that no signature database knows (dictionary search).

usage: python3 -I event_search.py --topic 0x2530eb4a... --words words_solidity.txt [--words more.txt]
           [--shapes '(address,uint256);(address);(uint256)'] [--pairs-top 3000]

Tries Name+shape for every word (capitalised, plus ed/d/s endings), prefix+Word for common event prefixes, and
Word1+Word2 pairs from the top N shortest words. A 256-bit match is real proof of the name (no collision risk),
unlike 4-byte selectors. The shape is the full argument tuple WITHOUT names or `indexed`: the event
`Cast(address indexed, uint256)` hashes as `Cast(address,uint256)`.
Speed: pycryptodome makes this about 25x faster than the pure-Python fallback.
Exit 0 on a hit, 1 otherwise.
"""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path


def load_evmkit():
    spec = importlib.util.spec_from_file_location("evmkit", Path(__file__).resolve().parent / "evmkit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load_evmkit()

PREFIXES = [
    "Added", "Removed", "Set", "Update", "Updated", "New", "Change", "Changed", "Is", "Has", "Add", "Remove",
    "Grant", "Revoke", "Block", "Unblock", "Allow", "Disallow", "Deny", "Ban", "Unban", "Whitelist", "Blacklist",
    "List", "Unlist", "Register", "Unregister", "Enable", "Disable", "Cast", "Re", "Un",
]
DEFAULT_SHAPES = (
    "(address,uint256);(address);(uint256);(address,address);(address,bool);(address,uint256,uint256);"
    "(address,address,uint256)"
)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--topic", required=True)
    ap.add_argument("--words", action="append", required=True)
    ap.add_argument("--shapes", default=DEFAULT_SHAPES)
    ap.add_argument("--pairs-top", type=int, default=3000)
    ap.add_argument("--triples-top", type=int, default=0,
                    help="also try Word1+Word2+Word3 over the first N words in file order (event_words.py ranks pieces "
                    "by frequency); N^3 hashes per shape, so keep N small here and use event_brute for big spaces")
    ap.add_argument("--report", help="write what was tried (spaces, hash count, hit or not) as JSON for result.json blockers")
    a = ap.parse_args()

    target = bytes.fromhex(a.topic.removeprefix("0x"))
    shapes = [s for s in a.shapes.split(";") if s]
    words: list[str] = []
    seen: set[str] = set()
    for p in a.words:
        for w in Path(p).read_text(errors="ignore").split():
            w = "".join(c for c in w if c.isalnum() or c == "_")
            if w and w.lower() not in seen:
                seen.add(w.lower())
                words.append(w)
    K.warn_slow_keccak()

    n = 0
    hit: list[str] = []
    tried: list[str] = []

    def check(name: str) -> bool:
        nonlocal n
        for sh in shapes:
            n += 1
            if K.keccak256((name + sh).encode()) == target:
                print("HIT", name + sh)
                hit.append(name + sh)
                return True
        return False

    def search() -> bool:
        caps = [w[0].upper() + w[1:] for w in words]
        tried.append(f"{len(caps)} words (+ed/d/s) from {', '.join(Path(p).name for p in a.words)}")
        for w in caps:
            if check(w) or any(check(w + suf) for suf in ("ed", "d", "s")):
                return True
        tried.append(f"{len(PREFIXES)} prefixes x words")
        for pre in PREFIXES:
            for w in caps:
                if check(pre + w):
                    return True
        short = sorted(caps, key=len)[: a.pairs_top]
        tried.append(f"pairs of the {len(short)} shortest words")
        for w1 in short:
            for w2 in short:
                if check(w1 + w2):
                    return True
        if a.triples_top:
            top = caps[: a.triples_top]
            tried.append(f"triples of the first {len(top)} words")
            for w1 in top:
                for w2 in top:
                    for w3 in top:
                        if check(w1 + w2 + w3):
                            return True
        return False

    found = search()
    if not found:
        print("no hit after", n, "hashes")
    if a.report:
        K.jdump({"kind": "event_name", "topic": "0x" + target.hex(), "shapes": shapes, "tried": tried, "hashes": n,
                 "hit": hit[0] if hit else None}, a.report)
    return 0 if found else 1


if __name__ == "__main__":
    raise SystemExit(main())
