"""Compile one source over a grid of solc settings and score each cell against the deployed bytecode.

usage: python3 -I grid_compile.py --source Contract.sol --contract Name --solc /path/to/solc-0.8.33 \\
           --runtime DEPLOYED_RUNTIME.hex [--creation CREATION_NO_ARGS.hex] --out OUTDIR \\
           [--optimizer off,on] [--runs 200,1,1000,10000,999999] [--via-ir false,true] \\
           [--evm default,cancun,prague,shanghai,paris] [--base-path DIR] [--remappings '@oz/=lib/oz/,..']
           [--libraries '{"LibA":"0x..","LibB":"0x.."}']   (link external library addresses; names are in --source)
           [--details '{"yul":false,"cse":false}']           (solc optimizer.details, applied to every optimizer-on cell)

Imports: when the source has `import` lines and no --base-path is given, the source's own directory is the base path,
so vendored files next to it (e.g. ./oz/token/ERC20/ERC20.sol) resolve without flattening; add --remappings for
`@openzeppelin/...`-style paths (the forge remappings.txt entries, comma separated).

Per cell: runtime/creation equality after CBOR-metadata strip (immutables masked), longest common prefix and
byte similarity. Writes OUTDIR/grid.json (all cells, best first) and, for the best cell,
OUTDIR/best.runtime.hex, best.creation.hex, best.settings.json, best.immutables.json.
Prints one line per cell. Exit 0 if any cell matches the runtime exactly, else 1.
"""

from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
import subprocess
from pathlib import Path


def load_mod(name: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load_mod("evmkit")
C = load_mod("compare")


def csv(s: str) -> list[str]:
    return [x.strip() for x in s.split(",") if x.strip()]


def solc_standard_json(solc: str, payload: dict, base_path: str | None) -> dict:
    cmd = [solc, "--standard-json"]
    if base_path:
        cmd += ["--base-path", base_path, "--allow-paths", base_path]
    p = subprocess.run(cmd, input=json.dumps(payload), capture_output=True, text=True, timeout=300, check=False)
    if not p.stdout:
        raise RuntimeError(f"solc produced no output: {p.stderr[:500]}")
    return json.loads(p.stdout)


def build_settings(opt: str, runs: int, via_ir: bool, evm: str, details: dict | None = None) -> dict:
    s: dict = {
        "optimizer": {"enabled": opt == "on", **({"runs": runs} if opt == "on" else {}), **({"details": details} if details and opt == "on" else {})},
        "viaIR": via_ir,
        "outputSelection": {
            "*": {"*": ["evm.bytecode.object", "evm.deployedBytecode.object", "evm.deployedBytecode.immutableReferences", "metadata"]}
        },
    }
    if evm != "default":
        s["evmVersion"] = evm
    return s


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True)
    ap.add_argument("--contract", required=True)
    ap.add_argument("--solc", required=True, help="path to the exact solc binary")
    ap.add_argument("--runtime", required=True, help="deployed runtime hex or file")
    ap.add_argument("--creation", help="creation code WITHOUT constructor args (hex or file)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--optimizer", default="off,on")
    ap.add_argument("--runs", default="200,1,1000,10000,999999")
    ap.add_argument("--via-ir", default="false,true")
    ap.add_argument("--evm", default="default,cancun,prague,shanghai,paris")
    ap.add_argument("--base-path", help="solc --base-path for imports (default: the source's directory when it has imports)")
    ap.add_argument("--remappings", default="", help="comma list of solc remappings, e.g. @openzeppelin/=lib/openzeppelin-contracts/")
    ap.add_argument("--details", help="JSON (or file) for optimizer.details, e.g. '{\"yul\": false, \"cse\": false}'")
    ap.add_argument("--libraries", help='JSON {"LibName": "0xaddr"} (or a file): link libraries the contract calls externally')
    ap.add_argument("--top", type=int, default=0, help="print only the best N cells (default: every cell)")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    src_path = Path(a.source)
    src_name = src_path.name
    src_text = src_path.read_text()
    sources = {src_name: {"content": src_text}}
    if not a.base_path and any(line.lstrip().startswith("import ") for line in src_text.splitlines()):
        a.base_path = str(src_path.resolve().parent)
        print(f"imports found: --base-path {a.base_path}")
    remaps = csv(a.remappings)
    details = None
    if a.details:
        details = json.loads(Path(a.details).read_text() if Path(a.details).is_file() else a.details)
    target_rt = K.read_hex(a.runtime)
    target_cr = K.read_hex(a.creation) if a.creation else None

    libs = None
    if a.libraries:
        raw = Path(a.libraries).read_text() if Path(a.libraries).is_file() else a.libraries
        libs = {src_name: json.loads(raw)}

    cells = []
    for opt, via, evm in itertools.product(csv(a.optimizer), csv(a.via_ir), csv(a.evm)):
        for runs in ([200] if opt == "off" else [int(x) for x in csv(a.runs)]):
            cells.append((opt, runs, via == "true", evm))

    results = []
    lines: list[tuple[bool, float, str]] = []
    best = None
    for opt, runs, via, evm in cells:
        settings = build_settings(opt, runs, via, evm, details)
        if libs:
            settings["libraries"] = libs
        if remaps:
            settings["remappings"] = remaps
        label = f"opt={opt}" + (f",runs={runs}" if opt == "on" else "") + f",viaIR={str(via).lower()},evm={evm}"
        try:
            res = solc_standard_json(a.solc, {"language": "Solidity", "sources": sources, "settings": settings}, a.base_path)
        except (RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
            results.append({"label": label, "error": str(e)})
            print(f"{label:55s} ERROR {e}")
            continue
        errs = [e for e in res.get("errors", []) if e.get("severity") == "error"]
        art = res.get("contracts", {}).get(src_name, {}).get(a.contract)
        if errs or not art:
            msg = (errs[0].get("formattedMessage", "") if errs else "contract not found").strip().splitlines()[0]
            results.append({"label": label, "error": msg})
            print(f"{label:55s} COMPILE-ERROR {msg[:90]}")
            continue
        rt = bytes.fromhex(art["evm"]["deployedBytecode"]["object"])
        cr = bytes.fromhex(art["evm"]["bytecode"]["object"])
        imm_refs = art["evm"]["deployedBytecode"].get("immutableReferences", {})
        ranges = K.immutable_ranges(imm_refs)
        rr = C.compare_code(target_rt, rt, ranges)
        rr.pop("_bodies")
        cell = {
            "label": label,
            "settings": {"optimizer": opt == "on", "runs": runs if opt == "on" else None, "viaIR": via, "evmVersion": evm},
            "runtime_match": rr["equal_after_metadata_strip"],
            "runtime_lcp_pct": rr["lcp_pct"],
            "runtime_similarity_pct": rr["similarity_pct"],
            "runtime_len_target_candidate": [rr["target_body_len"], rr["candidate_body_len"]],
        }
        if target_cr is not None:
            # mask immutables inside the embedded runtime template, and every CBOR block wherever it sits (solc may put
            # constructor-only data after the runtime, so the creation metadata is not always at the tail)
            at = cr.find(rt)
            cc = C.compare_code(K.mask_embedded_metadata(target_cr), K.mask_embedded_metadata(cr), ranges, base=at if at >= 0 else len(cr) - len(rt))
            cc.pop("_bodies")
            cell.update(
                creation_match=cc["equal_after_metadata_strip"],
                creation_lcp_pct=cc["lcp_pct"],
                creation_similarity_pct=cc["similarity_pct"],
            )
        results.append(cell)
        flag = "MATCH" if cell["runtime_match"] else "     "
        extra = f" creation={'MATCH' if cell.get('creation_match') else cell.get('creation_similarity_pct')}" if target_cr is not None else ""
        text = f"{label:55s} {flag} lcp={cell['runtime_lcp_pct']:6.2f}% sim={cell['runtime_similarity_pct']:6.2f}%"
        text += f" len={cell['runtime_len_target_candidate']}{extra}"
        lines.append((cell["runtime_match"], cell["runtime_similarity_pct"], text))
        key = (cell["runtime_match"], cell.get("creation_match", False), cell["runtime_similarity_pct"])
        if best is None or key > best[0]:
            best = (key, cell, rt, cr, imm_refs, art.get("metadata"))

    lines.sort(key=lambda x: (x[0], x[1]), reverse=True)
    for _m, _s, text in lines[: a.top or None]:
        print(text)
    results.sort(key=lambda c: (c.get("runtime_match", False), c.get("creation_match", False), c.get("runtime_similarity_pct", -1)), reverse=True)
    K.jdump({"source": str(src_path), "contract": a.contract, "solc": a.solc, "cells": results}, str(out / "grid.json"))
    if best:
        _, cell, rt, cr, imm, _meta = best
        (out / "best.runtime.hex").write_text(rt.hex() + "\n")
        (out / "best.creation.hex").write_text(cr.hex() + "\n")
        K.jdump(cell, str(out / "best.settings.json"))
        K.jdump(imm, str(out / "best.immutables.json"))
        print(f"\nbest: {cell['label']} runtime_match={cell['runtime_match']} sim={cell['runtime_similarity_pct']}%")
    return 0 if best and best[1]["runtime_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
