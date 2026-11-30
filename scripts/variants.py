"""Try many small source edits at one solc setting and rank them by match to the deployed runtime.

usage: python3 -I variants.py --source Contract.sol --contract Name --solc ./solc --runtime runtime.hex
           --variants variants.json [--runs 1] [--via-ir true] [--optimizer on] [--evm shanghai] [--imm V1,V2,..]
           [--keep-push4] [--libraries JSON] [--base-path DIR] [--remappings '@oz/=oz/,..'] [--creation creation.noargs.hex]

--creation scores the CREATION code (constructor, init order, ctor param decoding) against the on-chain creation code
without ctor args (fetch_chain.py's creation.noargs.hex) instead of the runtime; every CBOR block is masked wherever
it sits. Use it once the runtime matches and only the constructor differs (e.g. `10 ** decimals_` vs
`10 ** uint256(decimals_)`); --imm does not apply there (the creation template holds zeros for immutables).
Imports: with `import` lines and no --base-path, the source's directory is the base path (as in grid_compile.py).

variants.json: {"variant name": [["old text", "new text"], ["old", "new", "all"], ...], ...}
Each old text must occur exactly once unless the 3rd item is "all"; an empty list = the base source.
Prints one line per variant: runtime equal?, body length, byte similarity, opcode similarity, number of differing
hunks and differing ops; best first. Copy the winning edits into the source and repeat with the next hunk.
PUSH4 operands (selectors, error ids) are zeroed on both sides unless --keep-push4, so unfound names do not hide
structure; PUSH2 jump targets are masked in the opcode similarity.
Exit 0 if some variant matches the runtime exactly, else 1.
"""

from __future__ import annotations

import argparse
import difflib
import importlib.util
import json
import subprocess
from pathlib import Path


def load_mod(name: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


K = load_mod("evmkit")


def compile_one(solc: str, name: str, src: str, contract: str, settings: dict, base_path: str | None = None):
    payload = {"language": "Solidity", "sources": {name: {"content": src}}, "settings": settings}
    cmd = [solc, "--standard-json"] + (["--base-path", base_path, "--allow-paths", base_path] if base_path else [])
    p = subprocess.run(cmd, input=json.dumps(payload), capture_output=True, text=True, timeout=300, check=False)
    res = json.loads(p.stdout)
    errs = [e for e in res.get("errors", []) if e.get("severity") == "error"]
    if errs:
        return None, errs[0]["message"][:100]
    return res["contracts"][name][contract], None


def zero_push4(code: bytes) -> bytes:
    b = bytearray(code)
    for pc, _op, name, _imm in K.disasm(code):
        if name == "PUSH4":
            b[pc + 1:pc + 5] = bytes(4)
    return bytes(b)


def op_hunks(t: bytes, c: bytes):
    """(ratio, hunks, differing_ops) over opcode sequences with PUSH2 jump targets masked."""

    def norm(code: bytes) -> list[str]:
        return [n + (" *" if n == "PUSH2" else (" " + i.hex() if i else "")) for _pc, _op, n, i in K.disasm(code)]

    tn, cn = norm(t), norm(c)
    sm = difflib.SequenceMatcher(None, tn, cn, autojunk=False)
    h = [o for o in sm.get_opcodes() if o[0] != "equal"]
    return round(sm.ratio() * 100, 2), len(h), sum(max(i2 - i1, j2 - j1) for _, i1, i2, j1, j2 in h), (h[0][1] if h else len(tn))


def apply_edits(base: str, edits: list) -> tuple[str | None, str]:
    src = base
    for edit in edits:
        old, new = edit[0], edit[1]
        if len(edit) > 2 and edit[2] == "all" and old in src:
            src = src.replace(old, new)
            continue
        if src.count(old) != 1:
            return None, f"edit does not match exactly once ({src.count(old)}): {old[:40]!r}"
        src = src.replace(old, new)
    return src, ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True)
    ap.add_argument("--contract", required=True)
    ap.add_argument("--solc", required=True)
    ap.add_argument("--runtime", required=True, help="deployed runtime (still required with --creation, for the record)")
    ap.add_argument("--variants", required=True)
    ap.add_argument("--runs", type=int, default=200)
    ap.add_argument("--via-ir", default="true")
    ap.add_argument("--optimizer", default="on")
    ap.add_argument("--evm", default="shanghai")
    ap.add_argument("--libraries", help='JSON {"LibName": "0xaddr"} to link external libraries (as in grid_compile.py)')
    ap.add_argument("--base-path", help="solc --base-path for imports (default: the source's directory when it has imports)")
    ap.add_argument("--remappings", default="", help="comma list of solc remappings, e.g. @openzeppelin/=lib/openzeppelin-contracts/")
    ap.add_argument("--creation", help="score the creation code against this creation.noargs.hex instead of the runtime")
    ap.add_argument("--keep-push4", action="store_true", help="do not zero PUSH4 operands (selectors/error ids) before comparing")
    ap.add_argument("--imm", default="", help="comma list of 32-byte hex immutable values in the target (zeroed by value)")
    a = ap.parse_args()

    base = Path(a.source).read_text()
    if not a.base_path and any(line.lstrip().startswith("import ") for line in base.splitlines()):
        a.base_path = str(Path(a.source).resolve().parent)
    if a.creation:
        target = K.mask_embedded_metadata(K.read_hex(a.creation))
    else:
        target, _, _ = K.split_metadata(K.read_hex(a.runtime))
        for v in filter(None, a.imm.split(",")):
            target = target.replace(bytes.fromhex(v.removeprefix("0x").rjust(64, "0")), bytes(32))
    settings = {
        "optimizer": {"enabled": a.optimizer == "on", **({"runs": a.runs} if a.optimizer == "on" else {})},
        "viaIR": a.via_ir == "true",
        "outputSelection": {"*": {"*": ["evm.bytecode.object", "evm.deployedBytecode.object", "evm.deployedBytecode.immutableReferences"]}},
    }
    if a.evm != "default":
        settings["evmVersion"] = a.evm
    if a.libraries:
        raw = Path(a.libraries).read_text() if Path(a.libraries).is_file() else a.libraries
        settings["libraries"] = {Path(a.source).name: json.loads(raw)}
    remaps = [x.strip() for x in a.remappings.split(",") if x.strip()]
    if remaps:
        settings["remappings"] = remaps
    if not a.keep_push4:
        target = zero_push4(target)
    variants = json.loads(Path(a.variants).read_text())
    rows = []
    any_match = False
    for name, edits in variants.items():
        src, why = apply_edits(base, edits)
        if src is None:
            rows.append((-1, name, why))
            continue
        art, err = compile_one(a.solc, Path(a.source).name, src, a.contract, settings, a.base_path)
        if err or art is None:
            rows.append((-1, name, "COMPILE-ERROR " + str(err)))
            continue
        if a.creation:
            cb = K.mask_embedded_metadata(bytes.fromhex(art["evm"]["bytecode"]["object"]))
        else:
            d = art["evm"]["deployedBytecode"]
            cb, _, _ = K.split_metadata(bytes.fromhex(d["object"]))
            cb = K.mask_ranges(cb, K.immutable_ranges(d.get("immutableReferences", {})))
        if not a.keep_push4:
            cb = zero_push4(cb)
        sim = K.similarity(target, cb)
        r, hk, dops, first = op_hunks(target, cb)
        same = cb == target
        any_match = any_match or same
        score = float("inf") if same else first * 100000 - dops  # first differing op index ranks better than global similarity
        rows.append((score, name, f"{'MATCH' if same else '     '} len={len(cb)}/{len(target)} byte_sim={sim} op_sim={r} hunks={hk} diff_ops={dops} first_op={first}"))
    for _score, name, text in sorted(rows, key=lambda r: -r[0]):
        print(f"{name:40s} {text}")
    return 0 if any_match else 1


if __name__ == "__main__":
    raise SystemExit(main())
