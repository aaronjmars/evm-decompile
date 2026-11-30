"""Build event-name word lists from real code: Solidity trees, signature lists, and (optionally) 4byte's event list.

usage: python3 -I event_words.py --sol ./some-repos --sol lib/ [--sigs sigs.txt] [--4byte-pages 50] \\
           --names-out event_names.txt --pieces-out pieces.txt [--top 4000]

Writes two files for event_search.py / event_brute:
  --names-out   every whole event name seen (`event Foo(` in .sol, `Foo(` in signature lists), one per line
  --pieces-out  identifier pieces, most frequent first: event, function, error, modifier, struct, enum, contract and
                variable names split at camelCase / snake_case / digits (`RewardRateUpdated` -> Reward, Rate, Updated)
A name no dictionary holds is still, almost always, a few common code words glued together; event_brute (C, full
32-byte compare) and `event_search.py --triples-top` combine the pieces. --4byte-pages fetches public event
signatures from www.4byte.directory (100 per page, read-only, no key).
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import urllib.request
from pathlib import Path

EVENT_RE = re.compile(r"\bevent\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
DECL_RE = re.compile(r"\b(?:function|error|modifier|struct|enum|contract|interface|library|event)\s+([A-Za-z_][A-Za-z0-9_]*)")
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{2,40}\b")
COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
SIG_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\(")
SPLIT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|[A-Z]+|\d+")
KEYWORDS = {"pragma", "solidity", "import", "from", "contract", "interface", "library", "function", "returns", "return", "memory", "storage", "calldata", "public", "private", "internal", "external", "view", "pure", "payable", "virtual", "override", "emit", "event", "error", "revert", "require", "assert", "modifier", "struct", "enum", "mapping", "address", "uint256", "uint128", "uint64", "uint32", "uint16", "uint8", "int256", "bytes32", "bytes4", "bytes", "string", "bool", "true", "false", "if", "else", "for", "while", "do", "break", "continue", "new", "delete", "this", "super", "using", "indexed", "anonymous", "constant", "immutable", "unchecked", "assembly", "let", "try", "catch", "abstract", "is", "type", "constructor", "fallback", "receive", "license", "spdx", "identifier", "mit"}


def pieces(name: str) -> list[str]:
    return [p for p in SPLIT_RE.findall(name.replace("_", " ")) if p]


def fetch_4byte(pages: int) -> list[str]:
    out: list[str] = []
    url = "https://www.4byte.directory/api/v1/event-signatures/?format=json&ordering=id"
    for _ in range(pages):
        req = urllib.request.Request(url, headers={"user-agent": "evm-decompile"})
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read())
        out += [row.get("text_signature", "") for row in data.get("results", [])]
        url = data.get("next")
        if not url:
            break
        url = url.replace("http://", "https://", 1)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sol", action="append", default=[], help="directory with .sol files (recursive) or one file")
    ap.add_argument("--sigs", action="append", default=[], help="text file of signatures (Name(types) anywhere in it)")
    ap.add_argument("--4byte-pages", dest="fourbyte", type=int, default=0, help="pages of 4byte event signatures to fetch")
    ap.add_argument("--names-out", required=True)
    ap.add_argument("--pieces-out", required=True)
    ap.add_argument("--top", type=int, default=0, help="keep only the N most frequent pieces (default all)")
    ap.add_argument("--min-len", type=int, default=2, help="shortest piece kept")
    a = ap.parse_args()

    names: collections.Counter[str] = collections.Counter()
    cnt: collections.Counter[str] = collections.Counter()
    nfiles = 0
    for root in a.sol:
        p = Path(root).expanduser()
        files = [p] if p.is_file() else sorted(p.rglob("*.sol"))
        for f in files:
            try:
                text = f.read_text(errors="ignore")
            except OSError:
                continue
            nfiles += 1
            for n in EVENT_RE.findall(text):
                names[n] += 1
            for n in DECL_RE.findall(text):
                for pc in pieces(n):
                    cnt[pc] += 3  # declared names weigh more than any identifier
            code = COMMENT_RE.sub(" ", text)  # prose in comments ("The", "This") is not identifier vocabulary
            for ident in IDENT_RE.findall(code):
                if ident.lower() in KEYWORDS:
                    continue
                for pc in pieces(ident):
                    cnt[pc] += 1
    sig_lines: list[str] = []
    for s in a.sigs:
        sig_lines += Path(s).read_text(errors="ignore").splitlines()
    if a.fourbyte:
        got = fetch_4byte(a.fourbyte)
        print(f"4byte: {len(got)} event signatures", file=sys.stderr)
        sig_lines += got
    for line in sig_lines:
        for n in SIG_RE.findall(line):
            names[n] += 1
            for pc in pieces(n):
                cnt[pc] += 3

    # merge case forms: a piece is stored Capitalised (Pascal, the event style); all-caps acronyms (ERC, ETH, URI) kept as is
    merged: collections.Counter[str] = collections.Counter()
    for pc, c in cnt.items():
        if len(pc) < a.min_len or pc.isdigit():
            continue
        key = pc if pc.isupper() and len(pc) <= 5 else pc[0].upper() + pc[1:].lower()
        merged[key] += c
    ranked = [p for p, _c in merged.most_common(a.top or None)]
    Path(a.names_out).write_text("\n".join(n for n, _c in names.most_common()) + "\n")
    Path(a.pieces_out).write_text("\n".join(ranked) + "\n")
    print(f"{nfiles} .sol files, {len(sig_lines)} signature lines -> {len(names)} event names ({a.names_out}), "
          f"{len(ranked)} pieces ({a.pieces_out})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
