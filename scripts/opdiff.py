"""Instruction-level diff of two runtimes, robust to shifted jump targets and unknown selectors.

usage: python3 -I opdiff.py --target RUNTIME.hex --candidate COMPILED.hex [--immutables refs.json]
                            [--keep-push4] [--target-imm V1,V2,..] [--max-hunks 12] [--context 3]

Both sides: metadata stripped, immutable ranges zeroed, then disassembled. For alignment the immediates of PUSH2
(jump targets) and PUSH4 (selectors / error ids, unless --keep-push4) are masked; difflib then prints the hunks where
the opcode sequences differ with byte offsets on both sides. Zero hunks means identical modulo targets/selectors;
the final line says whether the real bytes also match. Use it to see WHICH statement of the source is wrong.
"""
from __future__ import annotations

import argparse
import difflib
import importlib.util
import json
from pathlib import Path


def load_evmkit():
    spec = importlib.util.spec_from_file_location("evmkit", Path(__file__).resolve().parent / "evmkit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load_evmkit()


def norm(ins, keep_push4: bool) -> str:
    _pc, _op, name, imm = ins
    if name == "PUSH2" or (name == "PUSH4" and not keep_push4):
        return name + " *"
    return name + (" " + imm.hex() if imm else "")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True)
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--immutables")
    ap.add_argument("--target-imm", help="comma list of 32-byte hex values of the deployed immutables (zeroed in the target by value, so a shifted layout still aligns)")
    ap.add_argument("--keep-push4", action="store_true")
    ap.add_argument("--max-hunks", type=int, default=12)
    ap.add_argument("--context", type=int, default=3)
    a = ap.parse_args()
    t, c = K.read_hex(a.target), K.read_hex(a.candidate)
    tb, _, _ = K.split_metadata(t)
    cb, _, _ = K.split_metadata(c)
    if a.target_imm:
        for v in a.target_imm.split(","):
            v = v.strip().removeprefix("0x").rjust(64, "0")
            tb = tb.replace(bytes.fromhex(v), bytes(32))
        if a.immutables:
            cb = K.mask_ranges(cb, K.immutable_ranges(json.loads(Path(a.immutables).read_text())))
    elif a.immutables:
        r = K.immutable_ranges(json.loads(Path(a.immutables).read_text()))
        tb, cb = K.mask_ranges(tb, r), K.mask_ranges(cb, r)
    tb, cb = K.mask_library_self(tb, cb)
    ta, ca = K.disasm(tb), K.disasm(cb)
    tn = [norm(i, a.keep_push4) for i in ta]
    cn = [norm(i, a.keep_push4) for i in ca]
    sm = difflib.SequenceMatcher(None, tn, cn, autojunk=False)
    hunks = [o for o in sm.get_opcodes() if o[0] != "equal"]
    print(f"target ops={len(ta)} bytes={len(tb)}  candidate ops={len(ca)} bytes={len(cb)}  hunks={len(hunks)}")
    for tag, i1, i2, j1, j2 in hunks[: a.max_hunks]:
        lo, ctx = max(i1 - a.context, 0), a.context
        print(f"--- {tag}  target ops {i1}-{i2} (byte 0x{ta[i1][0]:04x})  candidate ops {j1}-{j2} (byte 0x{(ca[j1][0] if j1 < len(ca) else len(cb)):04x})")
        for k in range(lo, i1):
            print("   ", K.fmt_ins(ta[k]))
        for k in range(i1, i2):
            print(" T-", K.fmt_ins(ta[k]))
        for k in range(j1, j2):
            print(" C+", K.fmt_ins(ca[k]))
        for k in range(i2, min(i2 + ctx, len(ta))):
            print("   ", K.fmt_ins(ta[k]))
    print("real bytes equal:", tb == cb)
    return 0 if tb == cb else 1


if __name__ == "__main__":
    raise SystemExit(main())
