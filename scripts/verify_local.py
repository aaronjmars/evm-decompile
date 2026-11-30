"""Local proof: build the forge project and compare it with the LIVE chain code (metadata stripped, immutables masked).

usage: python3 -I verify_local.py FORGE_DIR CHAIN ADDRESS RPC [--contract Target] [--no-build] [--forge PATH]
                                  [--creation-input FILE | --creation-noargs FILE] [--json]

CHAIN is a chain id, a name (base, ethereum, ...) or `auto` (use the chain the RPC serves). RPC is a JSON-RPC URL (never printed; keep the key in an env var).
Steps: forge build --skip test --force in FORGE_DIR, read out/**/<Contract>.json, eth_getCode(ADDRESS) from the RPC,
strip the CBOR metadata trailer on both sides, zero the immutable ranges (forge artifacts hold zeros there, the
live code holds the real values; the ranges come from the artifact's immutableReferences), compare.
With --creation-input (creation tx input, ctor args included) or --creation-noargs, also compares the creation code.
Without --contract it tries every artifact and picks the one that matches (else the most similar).
Result levels: "exact" (metadata identical too, a Sourcify full match is possible), "partial" (identical except
the metadata hash: the expected goal, Sourcify partial match), "no match".
Exit 0 = runtime equal after metadata strip, 1 = differs, 2 = usage or setup error.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
from pathlib import Path


def load_mod(name: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load_mod("evmkit")
C = load_mod("compare")


def forge_build(forge: str, root: Path) -> None:
    p = subprocess.run([forge, "build", "--root", str(root), "--skip", "test", "--force"], capture_output=True, text=True, timeout=600, check=False)
    if p.returncode != 0:
        sys.exit(f"forge build failed:\n{(p.stdout + p.stderr)[-1500:]}")


def artifacts(root: Path, contract: str | None) -> list[tuple[str, dict]]:
    found = []
    for f in sorted((root / "out").glob("*/*.json")):
        if f.parent.name in ("build-info",) or f.parent.name.endswith((".t.sol", ".s.sol")):
            continue
        if contract and f.stem != contract:
            continue
        try:
            art = json.loads(f.read_text())
        except json.JSONDecodeError:
            continue
        if art.get("deployedBytecode", {}).get("object", "0x") not in ("0x", ""):
            found.append((f"{f.parent.name}:{f.stem}", art))
    return found


def immutable_values(live: bytes, refs: dict) -> dict:
    """Live value at each immutable range, grouped by astId, with a flag when one id holds different values."""
    out = {}
    for ast_id, rs in (refs or {}).items():
        vals = sorted({live[r["start"]:r["start"] + r["length"]].hex() for r in rs})
        out[ast_id] = {"occurrences": len(rs), "values": vals, "consistent": len(vals) == 1}
    return out


def check(art: dict, live: bytes) -> dict:
    dep = art["deployedBytecode"]
    cand = K.read_hex(dep["object"])
    refs = dep.get("immutableReferences") or {}
    ranges = K.immutable_ranges(refs)
    r = C.compare_code(live, cand, ranges)
    tb, cb = r.pop("_bodies")
    if not r["equal_after_metadata_strip"]:
        r["divergence"] = C.locate(tb, cb, 4)
    r["immutable_ranges"] = len(ranges)
    r["immutable_values_live"] = immutable_values(live, refs)
    cm, tm = r["candidate_cbor"], r["target_cbor"]
    r["solc_version_equal"] = bool(cm and tm and cm.get("solc") == tm.get("solc"))
    r["level"] = "exact" if r["equal_after_metadata_strip"] and r["metadata_identical"] else ("partial" if r["equal_after_metadata_strip"] else "no match")
    meta = art.get("metadata") or {}
    r["compilation_target"] = (meta.get("settings") or {}).get("compilationTarget")
    r["compiler"] = (meta.get("compiler") or {}).get("version")
    return r


def compare_creation(art: dict, live_rt: bytes, creation_input: bytes | None, noargs: bytes | None) -> dict:
    cand = K.read_hex(art["bytecode"]["object"])
    ctor_args = ""
    if noargs is None:
        sp = K.split_creation(creation_input, live_rt)
        if not sp.get("found"):
            return {"error": "live runtime not found inside the creation input"}
        cut = sp["creation_len"]
        # solc can append data after the runtime (e.g. a constant it CODECOPYs when optimizing): the ctor args then start
        # at the end of OUR creation code, not at the end of the runtime
        if len(cand) > cut and len(creation_input) >= len(cand):
            cut = len(cand)
        noargs = creation_input[:cut]
        ctor_args = creation_input[cut:].hex()
    r = C.compare_code(noargs, cand)
    r.pop("_bodies")
    if not r["equal_after_metadata_strip"]:
        # the CBOR block sits in the middle of the creation code when data follows the runtime: mask it by position
        art_rt = K.read_hex(art["deployedBytecode"]["object"])
        io, ic = noargs.find(live_rt[:24]), cand.find(art_rt[:24])
        ml = int.from_bytes(live_rt[-2:], "big") + 2
        if io >= 0 and ic >= 0 and len(noargs) == len(cand) and ml <= len(live_rt):
            lo = io + len(live_rt) - ml
            if lo == ic + len(art_rt) - ml and noargs[:lo] == cand[:lo] and noargs[lo + ml:] == cand[lo + ml:]:
                r["equal_after_metadata_strip"] = True
                r["metadata_only_diff"] = noargs[lo:lo + ml] != cand[lo:lo + ml]
                r["metadata_identical"] = not r["metadata_only_diff"]
                r["similarity_pct"] = 100.0
                r["note"] = "metadata block masked by position inside the creation code (data follows the runtime)"
    r["constructor_args_hex"] = ctor_args
    return r


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("forge_dir")
    ap.add_argument("chain")
    ap.add_argument("address")
    ap.add_argument("rpc")
    ap.add_argument("--contract", help="artifact (contract) name; default: try all")
    ap.add_argument("--no-build", action="store_true", help="use the existing out/ directory")
    ap.add_argument("--forge", default="forge")
    ap.add_argument("--creation-input", help="creation tx input hex (file or string), ctor args included")
    ap.add_argument("--creation-noargs", help="creation code without ctor args (hex or file)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    root = Path(a.forge_dir).resolve()
    if not (root / "foundry.toml").is_file():
        print(f"no foundry.toml in {root}", file=sys.stderr)
        return 2
    cid = None if a.chain.lower() == "auto" else K.chain_id_of(a.chain)
    try:
        live_id = int(K.rpc(a.rpc, "eth_chainId", []), 16)
        if cid is None:
            cid = live_id
        elif live_id != cid:
            print(f"RPC is chain {live_id}, not {cid}", file=sys.stderr)
            return 2
        code = K.rpc(a.rpc, "eth_getCode", [a.address.lower(), "latest"])
    except K.RpcError as e:
        print(e, file=sys.stderr)
        return 2
    if code in ("0x", "0x0"):
        print("no code at that address", file=sys.stderr)
        return 2
    live = K.read_hex(code)
    if not a.no_build:
        forge_build(a.forge, root)
    arts = artifacts(root, a.contract)
    if not arts:
        print("no artifact with deployed bytecode found under out/", file=sys.stderr)
        return 2

    results = [(name, art, check(art, live)) for name, art in arts]
    results.sort(key=lambda x: (x[2]["equal_after_metadata_strip"], x[2]["similarity_pct"]), reverse=True)
    name, art, res = results[0]
    report = {"chain_id": cid, "address": a.address.lower(), "artifact": name, "runtime": res, "candidates_tried": len(results)}
    if a.creation_input or a.creation_noargs:
        cin = K.read_hex(a.creation_input) if a.creation_input else None
        cna = K.read_hex(a.creation_noargs) if a.creation_noargs else None
        report["creation"] = compare_creation(art, live, cin, cna)
    tgt = res.get("compilation_target") or {}
    if tgt and res["equal_after_metadata_strip"]:
        path, cname = next(iter(tgt.items()))
        cargs = (report.get("creation") or {}).get("constructor_args_hex", "")
        extra = f" --constructor-args 0x{cargs}" if cargs else ""
        report["verify_command"] = f"forge verify-contract {a.address} {path}:{cname} --chain {cid} --verifier sourcify{extra} --watch"

    if a.json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        print(f"artifact {name} ({report['candidates_tried']} tried)  compiler {res['compiler']}")
        print(f"runtime: {res['level'].upper()}  equal after metadata strip: {res['equal_after_metadata_strip']}  solc version equal: {res['solc_version_equal']}")
        print(f"  live body {res['target_body_len']} B, built body {res['candidate_body_len']} B, lcp {res['lcp_pct']}%, similarity {res['similarity_pct']}%")
        print(f"  immutable ranges masked: {res['immutable_ranges']}")
        for ast_id, v in res["immutable_values_live"].items():
            print(f"    id {ast_id}: {v['occurrences']}x, consistent={v['consistent']}, value(s) {', '.join('0x' + x.lstrip('0') for x in v['values'])}")
        if "divergence" in res:
            d = res["divergence"]
            print(f"  first diff at byte {d['first_diff_byte']} ({d['enclosing_function_hint']})")
        if "creation" in report:
            cr = report["creation"]
            if "error" in cr:
                print(f"creation: {cr['error']}")
            else:
                print(f"creation: equal after metadata strip: {cr['equal_after_metadata_strip']}  similarity {cr['similarity_pct']}%  ctor args {len(cr['constructor_args_hex']) // 2} B")
        if "verify_command" in report:
            print(f"next (only on the user's go): {report['verify_command']}")
    return 0 if res["equal_after_metadata_strip"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
