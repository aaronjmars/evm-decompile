"""Fingerprint a deployed contract before trying to match it.

usage: python3 -I fingerprint.py --runtime RUNTIME.hex [--creation INITCODE.hex] [--out fingerprint.json]
                                 [--chain-id N --address 0x..]   (labels only, no network access)

Reports: CBOR metadata (solc version, ipfs/bzzr), EVM-version hints (PUSH0 / MCOPY / TLOAD / CLZ),
selectors + jump targets, other 4-byte constants (error ids, call selectors; shifted `PUSH4 v PUSH1 n SHL` forms undone),
PUSH32 constants (event topic candidates), dispatcher style, codegen-style hints (legacy vs via-IR, optimizer),
and the creation split (creation code vs constructor args) when --creation is given.
All hints are heuristics: the grid compile is the proof.
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from collections import Counter
from pathlib import Path


def load_evmkit():
    spec = importlib.util.spec_from_file_location("evmkit", Path(__file__).resolve().parent / "evmkit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load_evmkit()

# Byte patterns that appear in solc legacy codegen with the optimizer OFF.
UNOPT_PATTERNS = {
    "identity_helper (DUP1 SWAP1 POP SWAP2 SWAP1 POP)": bytes.fromhex("819050919050"),
    "abi_encode_tail (PUSH0 PUSH1 0x20 ... )": bytes.fromhex("5f6020820190"),
    "calldata_len_check (DUP1 CALLDATASIZE SUB DUP2 ADD SWAP1)": bytes.fromhex("803603810190"),
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runtime", required=True, help="runtime bytecode (hex or path to hex file)")
    ap.add_argument("--creation", help="creation tx input / initcode incl. constructor args")
    ap.add_argument("--chain-id", type=int)
    ap.add_argument("--address")
    ap.add_argument("--out", help="write JSON here as well")
    a = ap.parse_args()

    rt = K.read_hex(a.runtime)
    body, meta, cbor = K.split_metadata(rt)
    ins = K.disasm(body)
    names = Counter(i[2] for i in ins)
    sel = K.dispatcher_map(body)

    fp: dict = {
        "chain_id": a.chain_id,
        "address": a.address,
        "runtime_len": len(rt),
        "runtime_body_len": len(body),
        "metadata_len": len(meta),
        "cbor": cbor,
        "starts_with_free_mem_ptr": body[:5] == bytes.fromhex("6080604052"),
        "evm_hints": {
            "PUSH0 (shanghai+)": names["PUSH0"] > 0,
            "MCOPY (cancun+)": names["MCOPY"] > 0,
            "TLOAD/TSTORE (cancun+)": names["TLOAD"] + names["TSTORE"] > 0,
            "CLZ (osaka+)": names["CLZ"] > 0,
            "BLOBHASH/BLOBBASEFEE (cancun+)": names["BLOBHASH"] + names["BLOBBASEFEE"] > 0,
        },
        "evm_hint_counts": {k: names[k] for k in ("PUSH0", "MCOPY", "TLOAD", "TSTORE", "CLZ", "BLOBHASH", "BLOBBASEFEE")},
        "evm_hints_note": "a count of 1-2 can be data bytes read as an opcode (e.g. a stray BLOBHASH in a Shanghai contract); the grid decides",
        "selectors": {f"0x{s:08x}": f"0x{d:04x}" for s, d in sorted(sel.items())},
        "n_selectors": len(sel),
        # error ids and call selectors outside the dispatcher; `PUSH4 v PUSH1 n SHL` (n != 0xe0) is undone, so these are
        # the real 4-byte values to look up or brute-force
        "other_selector_constants": {
            f"0x{v:08x}": [f"0x{pc:04x}" for pc in pcs] for v, pcs in sorted(K.push4_selectors(body).items()) if v not in sel and v not in (0, 0xFFFFFFFF)
        },
        "push32_constants": sorted({f"0x{i[3].hex()}" for i in ins if i[2] == "PUSH32"}),
        "n_jumpdest": names["JUMPDEST"],
        "has_fallback_or_receive_hint": names["CALLDATASIZE"] > 0 and not sel,
        "dispatcher_style": "binary_split (GT/LT on selector)" if names["GT"] > 0 and len(sel) > 4 else "linear",
        "unoptimized_legacy_hints": {k: body.count(v) for k, v in UNOPT_PATTERNS.items()},
    }
    unopt_score = sum(fp["unoptimized_legacy_hints"].values())
    fp["codegen_guess"] = (
        "legacy, optimizer OFF (many unoptimised ABI helper patterns)"
        if unopt_score >= 3
        else "legacy+optimizer or via-IR (few unoptimised helpers): grid decides"
    )
    if cbor:
        fp["compiler_from_metadata"] = {k: v for k, v in cbor.items() if k in ("solc", "ipfs", "bzzr0", "bzzr1", "experimental")}

    try:  # optional ABI / storage guess
        import evmole  # type: ignore

        info = evmole.contract_info(rt, selectors=True, arguments=True, state_mutability=True, storage=True)
        fp["evmole"] = {
            "functions": [
                {"selector": f"0x{f.selector}", "args": f.arguments, "mutability": f.state_mutability}
                for f in (info.functions or [])
            ],
            "storage": [
                {"slot": s.slot, "offset": s.offset, "type": s.type}
                for s in (info.storage or [])
            ],
        }
    except Exception as e:  # noqa: BLE001 - optional dependency, any failure is non-fatal
        fp["evmole"] = f"unavailable: {type(e).__name__}: {e}"

    if a.creation:
        init = K.read_hex(a.creation)
        fp["initcode_len"] = len(init)
        fp["creation_split"] = K.split_creation(init, rt)

    text = K.jdump(fp, a.out)
    sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
