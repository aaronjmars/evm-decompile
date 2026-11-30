"""Fetch the on-chain data of a deployed contract: runtime code, creation tx input, constructor args.

usage: python3 -I fetch_chain.py [--chain ID|NAME] --address 0x.. --rpc URL --out DIR [--creation-tx 0x..] [--creation-len N]

Run this LOCALLY (the RPC URL holds an API key; the sandbox never sees it), then upload DIR to the sandbox.
Writes into DIR:
  runtime.hex            deployed runtime code (eth_getCode, latest)
  creation_tx_input.hex  creation tx input (initcode + constructor args), when found
  creation.noargs.hex    creation code without constructor args (the runtime is located inside the initcode; the end is
                         the init code's `PUSH <size> CODESIZE SUB`, which also covers data solc appends after the runtime)
  ctor_args.hex          constructor args (hex, may be empty)
  meta.json              chain id, address, creation tx, block, creator, direct deploy flag, lengths
The creation tx is found without an explorer: binary search for the first block whose code is non-empty
(needs an archive node), then the receipt with contractAddress == address (direct deploy). For factory-made
contracts it falls back to trace_block (CREATE/CREATE2 trace). If neither works, pass --creation-tx.
Never prints the RPC URL.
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


def first_block_with_code(url: str, addr: str, latest: int) -> int:
    lo, hi = 0, latest
    while lo < hi:
        mid = (lo + hi) // 2
        if K.rpc(url, "eth_getCode", [addr, hex(mid)]) in ("0x", "0x0"):
            lo = mid + 1
        else:
            hi = mid
    return lo


def find_in_block(url: str, addr: str, block: int) -> dict | None:
    """Creation tx of addr inside one block: direct deploy via receipts, else a CREATE trace."""
    try:
        receipts = K.rpc(url, "eth_getBlockReceipts", [hex(block)]) or []
    except K.RpcError:
        receipts = []
    for r in receipts:
        if (r.get("contractAddress") or "").lower() == addr:
            return {"tx": r["transactionHash"], "direct": True}
    try:
        traces = K.rpc(url, "trace_block", [hex(block)]) or []
    except K.RpcError:
        return None
    for t in traces:
        res = t.get("result") or {}
        if t.get("type") == "create" and (res.get("address") or "").lower() == addr:
            return {"tx": t["transactionHash"], "direct": False, "init": t["action"]["init"], "creator": t["action"]["from"]}
    return None


def from_tx(url: str, addr: str, txh: str) -> dict:
    rec = K.rpc(url, "eth_getTransactionReceipt", [txh])
    if not rec:
        raise SystemExit("creation tx not found on this RPC")
    out = {"tx": txh, "direct": (rec.get("contractAddress") or "").lower() == addr, "block": int(rec["blockNumber"], 16)}
    if not out["direct"]:
        try:
            for t in K.rpc(url, "trace_transaction", [txh]) or []:
                res = t.get("result") or {}
                if t.get("type") == "create" and (res.get("address") or "").lower() == addr:
                    out.update(init=t["action"]["init"], creator=t["action"]["from"])
        except K.RpcError:
            pass
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--chain", help="optional chain id or name, checked against the RPC; default: whatever chain the RPC serves")
    ap.add_argument("--address", required=True)
    ap.add_argument("--rpc", required=True, help="JSON-RPC URL (may contain a key; never printed)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--creation-tx", help="creation tx hash, skips the block search")
    ap.add_argument("--creation-len", type=int, help="bytes of creation code before the ctor args (overrides the detected split)")
    a = ap.parse_args()

    addr = a.address.lower()
    cid = K.chain_id_of(a.chain) if a.chain else None
    try:
        live = int(K.rpc(a.rpc, "eth_chainId", []), 16)
        if cid is None:
            cid = live
        elif live != cid:
            raise SystemExit(f"RPC is chain {live}, not {cid}")
        code = K.rpc(a.rpc, "eth_getCode", [addr, "latest"])
        if code in ("0x", "0x0"):
            raise SystemExit("no code at that address (EOA, self-destructed, or wrong chain)")
        meta: dict = {"chain_id": cid, "address": addr, "runtime_len": (len(code) - 2) // 2}
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "runtime.hex").write_text(code + "\n")

        info = None
        try:
            if a.creation_tx:
                info = from_tx(a.rpc, addr, a.creation_tx)
            else:
                latest = int(K.rpc(a.rpc, "eth_blockNumber", []), 16)
                block = first_block_with_code(a.rpc, addr, latest)
                meta["deploy_block"] = block
                info = find_in_block(a.rpc, addr, block)
        except K.RpcError as e:
            print(f"creation lookup failed: {e}", file=sys.stderr)
        if info and "init" not in info:
            tx = K.rpc(a.rpc, "eth_getTransactionByHash", [info["tx"]])
            info.update(init=tx["input"], creator=tx["from"], block=int(tx["blockNumber"], 16))
            info["to"] = tx.get("to")
        if info:
            init_hex = info["init"]
            meta.update(creation_tx=info["tx"], direct_deploy=info["direct"], creator=info.get("creator"), deploy_block=info.get("block", meta.get("deploy_block")))
            (out / "creation_tx_input.hex").write_text(init_hex + "\n")
            rt = K.read_hex(code)
            sp = K.split_creation(K.read_hex(init_hex), rt)
            meta["creation_split"] = {k: v for k, v in sp.items() if k != "constructor_args_hex"}
            init = K.read_hex(init_hex)
            if a.creation_len is not None:
                if not 0 < a.creation_len <= len(init):
                    raise SystemExit(f"--creation-len {a.creation_len} is outside the creation input (1..{len(init)})")
                sp.update(found=True, creation_len=a.creation_len, constructor_args_hex=init[a.creation_len:].hex(),
                          constructor_args_len=len(init) - a.creation_len, creation_len_source="--creation-len")
                meta["creation_split"] = {k: v for k, v in sp.items() if k != "constructor_args_hex"}
            if sp.get("found"):
                (out / "creation.noargs.hex").write_text(init[: sp["creation_len"]].hex() + "\n")
                (out / "ctor_args.hex").write_text(sp["constructor_args_hex"] + "\n")
                if "runtime_offset_in_creation" in sp and sp["runtime_offset_in_creation"] + len(rt) < sp["creation_len"]:
                    print(f"note: {sp['creation_len'] - sp['runtime_offset_in_creation'] - len(rt)} B of constructor data follow the "
                          "runtime (boundary read from the init code's PUSH <size> CODESIZE SUB)", file=sys.stderr)
            else:
                print("runtime not found inside the creation input (proxy-style or factory init): split by hand", file=sys.stderr)
        else:
            print("creation tx not found: only runtime.hex written (pass --creation-tx 0x.. to add the rest)", file=sys.stderr)
    except K.RpcError as e:
        raise SystemExit(str(e)) from None
    (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
