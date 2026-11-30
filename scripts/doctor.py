#!/usr/bin/env python3
"""Check that this machine is ready to run evm-decompile. Prints one line per check and what to do if it fails.

usage: python3 -I scripts/doctor.py [--rpc URL]    (default: $RPC_URL; the URL is never printed)

Exit 0 when every required check passes. Optional checks only warn.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

CHAINS = {1: "Ethereum", 10: "Optimism", 56: "BNB Chain", 100: "Gnosis", 137: "Polygon", 8453: "Base", 42161: "Arbitrum",
          43114: "Avalanche", 59144: "Linea", 534352: "Scroll", 81457: "Blast", 11155111: "Sepolia"}
FAILS: list[str] = []


def line(state: str, what: str, hint: str = "") -> None:
    print(f"{state:5} {what}" + (f"\n      -> {hint}" if hint else ""))
    if state == "FAIL":
        FAILS.append(what)


def tool_version(cmd: str) -> str | None:
    path = shutil.which(cmd)
    if not path:
        return None
    try:
        out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=20, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return "found"
    lines = out.strip().splitlines() or ["found"]
    return next((x for x in lines if "Version" in x), lines[0])


def rpc_chain_id(url: str) -> int:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": "evm-decompile"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return int(json.load(r)["result"], 16)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpc", default=os.environ.get("RPC_URL", ""))
    a = ap.parse_args()

    print("Required")
    v = sys.version_info
    if v >= (3, 10):
        line("ok", f"Python {v.major}.{v.minor}")
    else:
        line("FAIL", f"Python {v.major}.{v.minor}", "install Python 3.10 or newer")

    for cmd in ("forge", "cast"):
        ver = tool_version(cmd)
        if ver:
            line("ok", f"{cmd}: {ver}")
        else:
            line("FAIL", f"{cmd} not found", "install Foundry: https://getfoundry.sh (then run `foundryup`)")

    if not a.rpc:
        line("FAIL", "no RPC URL", "export RPC_URL=https://... (an archive node for the chain, e.g. Alchemy or QuickNode)")
    else:
        try:
            cid = rpc_chain_id(a.rpc)
            line("ok", f"RPC answers: chain {cid} ({CHAINS.get(cid, 'EVM chain')}); the skill works on this chain")
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as e:
            line("FAIL", f"RPC did not answer eth_chainId ({type(e).__name__})", "check the URL and key in $RPC_URL")

    print("\nOptional")
    ver = tool_version("solc")
    line("ok" if ver else "warn", f"solc: {ver}" if ver else "no local solc",
         "" if ver else "only needed for tests/test_kit.py; the skill fetches the exact solc it needs")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    line("ok" if cc else "warn", "C compiler found" if cc else "no C compiler",
         "" if cc else "needed to build the fast name brute-forcers (selector_brute, event_brute) locally")
    if os.environ.get("E2B_API_KEY"):
        try:
            import e2b  # noqa: F401
            line("ok", "E2B ready: the bundled vm.py can run heavy steps in a cloud VM")
        except ImportError:
            line("warn", "E2B key set but the `e2b` package is missing", "pip install e2b")
    else:
        line("info", "heavy steps run here, or on any Linux x86-64 VM or container you give the agent",
             "optional: set E2B_API_KEY and `pip install e2b` to use the bundled E2B wrapper")

    print()
    if FAILS:
        print(f"Not ready: {len(FAILS)} required check(s) failed.")
        return 1
    print("Ready. Restart your agent (Claude Code, Codex, ...) and ask: Decompile and verify the unverified contract 0x...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
