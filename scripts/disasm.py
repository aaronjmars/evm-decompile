"""Disassemble a byte range of a runtime or creation code, with jump-target and selector annotations.

usage: python3 -I disasm.py CODE.hex [--from 0x31f] [--to 0x400] [--around 0x3c2 --context 20] [--keep-metadata]
       python3 -I disasm.py out/r3            (candidate dump: writes best.runtime.asm / best.creation.asm there)
       python3 -I disasm.py CODE.hex --out code.asm

CODE is hex or a file (best.runtime.hex, runtime.hex, creation.noargs.hex). Each line is `pc: OP imm`, plus
`<- jumpdest` for JUMPDESTs some PUSH2 targets and `sel 0x..` for dispatcher dests. Use it next to opdiff.py to read
a candidate around a hunk without writing a throwaway script. Given a grid round directory, it dumps the whole best
candidate (runtime and creation) to .asm files, so `diff`/`difft` against a dump of the target works too.
For a reading with a named value in every stack slot, use symstack.py.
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


def listing(code: bytes, lo: int = 0, hi: int | None = None, around: int | None = None, context: int = 16) -> list[str]:
    ins = K.disasm(code)
    targets = {int.from_bytes(i[3], "big") for i in ins if i[2] == "PUSH2" and i[3]}
    sel_at = {d: s for s, d in K.dispatcher_map(code).items()}
    if around is not None:
        k = max((n for n, i in enumerate(ins) if i[0] <= around), default=0)
        rows = ins[max(k - context, 0):k + context + 1]
    else:
        end = hi if hi is not None else len(code)
        rows = [i for i in ins if lo <= i[0] < end]
    out = []
    for i in rows:
        note = ""
        if i[2] == "JUMPDEST" and i[0] in targets:
            note += "   <- jumpdest"
        if i[0] in sel_at:
            note += f"   sel 0x{sel_at[i[0]]:08x}"
        if around is not None and i[0] <= around < i[0] + 1 + len(i[3]):
            note += "   <-- here"
        out.append(K.fmt_ins(i) + note)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("code", help="hex, a hex file, or a grid round dir holding best.runtime.hex")
    ap.add_argument("--from", dest="lo", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--to", dest="hi", type=lambda x: int(x, 0))
    ap.add_argument("--around", type=lambda x: int(x, 0), help="center pc (overrides --from/--to)")
    ap.add_argument("--context", type=int, default=16, help="ops each side of --around")
    ap.add_argument("--keep-metadata", action="store_true", help="do not strip the CBOR trailer")
    ap.add_argument("--out", help="write the listing to this file instead of stdout")
    a = ap.parse_args()

    src = Path(a.code) if len(a.code) < 1024 else None
    if src is not None and src.is_dir():
        wrote = 0
        for name in ("best.runtime.hex", "best.creation.hex"):
            f = src / name
            if not f.is_file():
                continue
            code = K.read_hex(str(f))
            if not a.keep_metadata and name == "best.runtime.hex":
                code = K.split_metadata(code)[0]
            dest = f.with_suffix(".asm")
            lines = listing(code, a.lo, a.hi)
            dest.write_text("\n".join(lines) + "\n")
            print(f"wrote {dest} ({len(lines)} ops, {len(code)} bytes)")
            wrote += 1
        if not wrote:
            raise SystemExit(f"{src} holds no best.runtime.hex or best.creation.hex")
        return 0

    code = K.read_hex(a.code)
    if not a.keep_metadata:
        code = K.split_metadata(code)[0]
    lines = listing(code, a.lo, a.hi, a.around, a.context)
    if a.out:
        Path(a.out).write_text("\n".join(lines) + "\n")
        print(f"wrote {a.out} ({len(lines)} ops)")
    else:
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
