"""Compare a candidate bytecode against the deployed one, ignoring the CBOR metadata trailer.

usage: python3 -I compare.py --target DEPLOYED.hex --candidate COMPILED.hex
                             [--immutables refs.json] [--context 6] [--json]

--immutables: solc `immutableReferences` JSON ({astId: [{start, length}]}); those byte ranges are zeroed
              on both sides (deployed code holds the real values, compiled code holds zeros).
Exit code 0 = identical after metadata strip (a Sourcify "partial match" level result), 1 = differs.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path


def load_evmkit():
    spec = importlib.util.spec_from_file_location("evmkit", Path(__file__).resolve().parent / "evmkit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load_evmkit()


def compare_code(target: bytes, cand: bytes, imm_ranges: list[tuple[int, int]] | None = None, base: int = 0) -> dict:
    """Strip metadata on both sides, mask immutables, report equality + match metrics."""
    tb, tm, tc = K.split_metadata(target)
    cb, cm, cc = K.split_metadata(cand)
    if imm_ranges:
        tb = K.mask_ranges(tb, imm_ranges, base)
        cb = K.mask_ranges(cb, imm_ranges, base)
    tb, cb = K.mask_library_self(tb, cb)
    p = K.lcp(tb, cb)
    return {
        "equal_after_metadata_strip": tb == cb,
        "metadata_only_diff": tb == cb and tm != cm,
        "metadata_identical": tm == cm,
        "target_body_len": len(tb),
        "candidate_body_len": len(cb),
        "lcp_bytes": p,
        "lcp_pct": round(100.0 * p / max(len(tb), 1), 2),
        "similarity_pct": K.similarity(tb, cb),
        "target_cbor": tc,
        "candidate_cbor": cc,
        "_bodies": (tb, cb),
    }


def function_hint(code: bytes, ins: list, p: int) -> str | None:
    """Best guess of the function holding byte p. The dispatcher dests are the per-selector ABI-decode stubs (legacy
    codegen puts them together near the start); each stub pushes the entry of its body, which sits further on. So:
    inside the stub area -> that selector's stub; past it -> the selector whose body entry (a PUSH2 JUMPDEST target
    pushed by exactly one stub) is the last one at or before p. A heuristic: shared helpers sit between bodies."""
    sel = K.dispatcher_map(code)
    if not sel:
        return None
    dests = sorted((d, s) for s, d in sel.items())
    if p < dests[0][0]:
        return "dispatcher"
    jds = {i[0] for i in ins if i[2] == "JUMPDEST"}
    # bodies and shared helpers sit after every stub, so the first jump target past the last dest that an EARLIER stub
    # pushes is where the stub area ends; also cap it at the last stub's first STOP/RETURN
    last = dests[-1][0]
    ends = [pc + 1 for pc, _op, name, _imm in ins if pc >= last and name in ("STOP", "RETURN")][:1]
    for pc, _op, name, imm in ins:
        if dests[0][0] <= pc < last and name == "PUSH2" and imm:
            t = int.from_bytes(imm, "big")
            if t > last and t in jds:
                ends.append(t)
    stub_end = min(ends) if ends else last + 0x40
    owners: dict[int, set[int]] = {}
    for k, (d, s) in enumerate(dests):
        end = dests[k + 1][0] if k + 1 < len(dests) else stub_end
        for pc, _op, name, imm in ins:
            if d <= pc < end and name == "PUSH2" and imm:
                t = int.from_bytes(imm, "big")
                if t >= stub_end and t in jds:
                    owners.setdefault(t, set()).add(s)
    if p < stub_end:
        for d, s in reversed(dests):
            if d <= p:
                return f"ABI-decode stub of selector 0x{s:08x} (dest 0x{d:04x})"
    bodies = sorted((t, next(iter(o))) for t, o in owners.items() if len(o) == 1 and t <= p)
    if bodies:
        t, s = bodies[-1]
        return f"likely body of selector 0x{s:08x} (entry 0x{t:04x}) or a shared helper after it"
    return "past the selector stubs, owner unknown (see last_jumpdest_before)"


def locate(tb: bytes, cb: bytes, context: int) -> dict:
    """First divergence at byte level, as opcodes with context and the enclosing function."""
    p = K.lcp(tb, cb)
    ta, ca = K.disasm(tb), K.disasm(cb)

    def idx_at(ins, pc):
        k = 0
        for n, i in enumerate(ins):
            if i[0] <= pc:
                k = n
        return k

    ti, ci = idx_at(ta, p), idx_at(ca, p)
    lo = max(ti - context, 0)
    func = function_hint(tb, ta, p)
    last_jd = max((i[0] for i in ta if i[2] == "JUMPDEST" and i[0] <= p), default=None)
    return {
        "first_diff_byte": p,
        "enclosing_function_hint": func,
        "last_jumpdest_before": last_jd,
        "target_ops": [K.fmt_ins(i) + ("   <-- first diff" if n == ti else "") for n, i in enumerate(ta[lo:ti + context + 1], lo)],
        "candidate_ops": [K.fmt_ins(i) + ("   <-- first diff" if n == ci else "") for n, i in enumerate(ca[max(ci - context, 0):ci + context + 1], max(ci - context, 0))],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help="deployed runtime (hex or file)")
    ap.add_argument("--candidate", required=True, help="compiled runtime (hex or file)")
    ap.add_argument("--immutables", help="JSON file with solc immutableReferences")
    ap.add_argument("--context", type=int, default=6)
    ap.add_argument("--json", action="store_true", help="machine output only")
    a = ap.parse_args()

    t, c = K.read_hex(a.target), K.read_hex(a.candidate)
    ranges = K.immutable_ranges(json.loads(Path(a.immutables).read_text())) if a.immutables else None
    r = compare_code(t, c, ranges)
    tb, cb = r.pop("_bodies")
    if not r["equal_after_metadata_strip"]:
        r["divergence"] = locate(tb, cb, a.context)
    if a.json:
        sys.stdout.write(json.dumps(r, indent=2) + "\n")
    else:
        print(f"equal after metadata strip: {r['equal_after_metadata_strip']}  (metadata-only diff: {r['metadata_only_diff']})")
        print(f"body len target/candidate: {r['target_body_len']}/{r['candidate_body_len']}  lcp: {r['lcp_bytes']} ({r['lcp_pct']}%)  similarity: {r['similarity_pct']}%")
        if "divergence" in r:
            d = r["divergence"]
            print(f"first diff at byte {d['first_diff_byte']} ({d['enclosing_function_hint']})")
            print("--- target")
            print("\n".join(d["target_ops"]))
            print("--- candidate")
            print("\n".join(d["candidate_ops"]))
    return 0 if r["equal_after_metadata_strip"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
