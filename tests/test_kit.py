"""Checks for the kit tools on the fixture tests/fixtures/Vault.sol, built with a local solc (skipped if none).

usage: python3 -I tests/test_kit.py [--solc solc] [--forge]    (--forge also runs the real-address fuzz test)

Covers symstack.py (constructor param map on legacy optimizer off/on and via-IR, runtime reading of one function),
disasm.py (candidate dump), event_brute.c + event_search.py --triples-top (a name in no word list), and
gen_fuzz_test.py --real-address (generation; with --forge a full forge run against a second build of the same code).
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent / "scripts"
FIX = HERE / "fixtures" / "Vault.sol"
FAILS: list[str] = []


def check(cond: bool, what: str) -> None:
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def run(*args: str, ok: tuple[int, ...] = (0,)) -> str:
    p = subprocess.run([sys.executable, "-I", *args], capture_output=True, text=True, check=False)
    if p.returncode not in ok:
        raise SystemExit(f"{args[0]} exited {p.returncode}: {p.stderr[-800:]}")
    return p.stdout


def build(solc: str, src: Path, settings: dict) -> dict:
    payload = {
        "language": "Solidity",
        "sources": {src.name: {"content": src.read_text()}},
        "settings": {**settings, "outputSelection": {"*": {"*": [
            "evm.bytecode.object", "evm.deployedBytecode.object", "evm.deployedBytecode.immutableReferences"]}}},
    }
    out = json.loads(subprocess.run([solc, "--standard-json"], input=json.dumps(payload), capture_output=True, text=True,
                                    check=True).stdout)
    errs = [e for e in out.get("errors", []) if e["severity"] == "error"]
    if errs:
        raise SystemExit(errs[0]["formattedMessage"])
    return out["contracts"][src.name]["Target"]["evm"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--solc", default=shutil.which("solc"))
    ap.add_argument("--forge", action="store_true")
    a = ap.parse_args()
    if not a.solc:
        print("skip: no solc on PATH")
        return 0
    tmp = Path(tempfile.mkdtemp(prefix="evmkit-test-"))
    cells = {
        "legacy-off": {"optimizer": {"enabled": False}},
        "legacy-on": {"optimizer": {"enabled": True, "runs": 200}},
        "via-ir": {"optimizer": {"enabled": True, "runs": 200}, "viaIR": True},
    }
    for label, settings in cells.items():
        evm = build(a.solc, FIX, settings)
        cr = tmp / f"{label}.creation.hex"
        cr.write_text(evm["bytecode"]["object"])
        rt = tmp / f"{label}.runtime.hex"
        rt.write_text(evm["deployedBytecode"]["object"])
        imm = tmp / f"{label}.immutables.json"
        imm.write_text(json.dumps(evm["deployedBytecode"]["immutableReferences"]))
        js = tmp / f"{label}.sym.json"
        run(str(KIT / "symstack.py"), str(cr), "--creation", "--ctor-words", "4", "--imm-refs", str(imm), "--json", str(js))
        pm = json.loads(js.read_text())["param_map"]
        # constructor(token_, owner_, feeTo_, cap_): owner = slot 0, token = slot 1, cap = slot 2, feeTo immutable
        check(pm.get("arg0", {}).get("slots") == ["1"], f"{label}: arg0 (token_) -> slot 1")
        check(pm.get("arg1", {}).get("slots") == ["0"], f"{label}: arg1 (owner_) -> slot 0")
        check(pm.get("arg3", {}).get("slots") == ["2"], f"{label}: arg3 (cap_) -> slot 2")
        want = sorted(r["start"] for refs in json.loads(imm.read_text()).values() for r in refs)
        check(sorted(pm.get("arg2", {}).get("immutables", [])) == want, f"{label}: arg2 (feeTo_) -> immutables at solc's offsets {want}")
        out = run(str(KIT / "symstack.py"), str(rt), "--sig", "queue(uint256)", "--imm-refs", str(imm))
        check("SSTORE map5[keccak(" in out and "this" in out, f"{label}: queue() writes batches[keccak(this, caller, ..)]")
        check("SSTORE map4[" in out and "LOG3" in out, f"{label}: queue() credit[caller] update and BatchQueued log")
        check("REVERT error 0x" in out and "Panic(0x11)" in out, f"{label}: queue() reverting paths (CapExceeded, overflow)")
        out = run(str(KIT / "symstack.py"), str(rt), "--sig", "skim(uint256)", "--imm-refs", str(imm))
        check("immutable@" in out, f"{label}: skim() reads feeTo as an immutable")

    rd = tmp / "r1"
    rd.mkdir()
    shutil.copy(tmp / "legacy-on.runtime.hex", rd / "best.runtime.hex")
    shutil.copy(tmp / "legacy-on.creation.hex", rd / "best.creation.hex")
    run(str(KIT / "disasm.py"), str(rd))
    asm = (rd / "best.runtime.asm").read_text()
    check("sel 0x" in asm and "JUMPDEST" in asm, "disasm.py DIR writes best.runtime.asm with selector notes")

    # event name in no list: three pieces glued, found with a full 32-byte compare
    pieces = tmp / "pieces.txt"
    pieces.write_text("Set\nData\nFee\nReserve\nOwner\nUpdated\nVault\nSkimmed\nToken\n")
    import importlib.util

    spec = importlib.util.spec_from_file_location("evmkit", KIT / "evmkit.py")
    K = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(K)
    topic = "0x" + K.keccak256(b"VaultFeeSkimmed(address,uint256)").hex()
    out = run(str(KIT / "event_search.py"), "--topic", topic, "--words", str(pieces), "--shapes", "(address,uint256)", "--pairs-top", "9", ok=(1,))
    check("HIT" not in out, "event_search without triples misses VaultFeeSkimmed (before)")
    rep = tmp / "ev.json"
    out = run(str(KIT / "event_search.py"), "--topic", topic, "--words", str(pieces), "--shapes", "(address,uint256)",
              "--pairs-top", "9", "--triples-top", "9", "--report", str(rep))
    check("HIT VaultFeeSkimmed(address,uint256)" in out, "event_search --triples-top finds VaultFeeSkimmed")
    check(json.loads(rep.read_text())["hit"] == "VaultFeeSkimmed(address,uint256)", "event_search --report records the hit")
    cc = shutil.which("cc")
    if cc:
        exe = tmp / "event_brute"
        subprocess.run([cc, "-O2", "-o", str(exe), str(KIT / "event_brute.c")], check=True)
        p = subprocess.run([str(exe), "-w", str(pieces), "-t", f"{topic}:(address,uint256)", "-k", "3"], capture_output=True, text=True, check=False)
        check(p.returncode == 0 and "HIT VaultFeeSkimmed(address,uint256)" in p.stdout, "event_brute finds VaultFeeSkimmed")
        p = subprocess.run([str(exe), "-w", str(pieces), "-t", f"{topic}:(address,uint256)", "-k", "2"], capture_output=True, text=True, check=False)
        check(p.returncode == 1 and "HIT" not in p.stdout, "event_brute -k 2 has no hit (no false positive)")

    # real-address fuzz test generation
    owner = "0x0000000000000000000000000000000000000b0b"
    token = "0x7070707070707070707070707070707070707070"
    args = token[2:].rjust(64, "0") + owner[2:].rjust(64, "0") + owner[2:].rjust(64, "0") + hex(1000)[2:].rjust(64, "0")
    other = tmp / "deployed"
    other.mkdir()
    (other / "Vault.sol").write_text(FIX.read_text() + "// other source text: only the CBOR hash differs\n")
    evm_b = build(a.solc, other / "Vault.sol", cells["legacy-on"])
    (other / "creation_tx_input.hex").write_text(evm_b["bytecode"]["object"] + args)
    (other / "runtime.hex").write_text(evm_b["deployedBytecode"]["object"])
    (other / "mock.hex").write_text("602a60005260206000f3")  # returns 42 to any call
    proj = tmp / "fz"
    (proj / "test").mkdir(parents=True)
    run(str(KIT / "gen_fuzz_test.py"), "--compiled-creation", str(tmp / "legacy-on.creation.hex"), "--ctor-args", args,
        "--onchain-creation", str(other / "creation_tx_input.hex"), "--runtime", str(other / "runtime.hex"),
        "--pre-etch", f"{token}:{other / 'mock.hex'}", "--callers", owner, "--map-slots", "4", "--slots", "6",
        "--real-address", "0x00000000000000000000000000000000000Ba5e5", "--pool", owner,
        "--ops", f"0x{K.selector_of('queue(uint256)'):08x}:uint256;0x{K.selector_of('skim(uint256)'):08x}:uint256",
        "--out", str(proj / "test" / "Equiv.t.sol"))
    t = (proj / "test" / "Equiv.t.sol").read_text()
    check("_deployAt(initA)" in t and "testFuzz_realAddrStructured" in t, "gen_fuzz_test --real-address writes the real-address tests")
    if a.forge:
        (proj / "foundry.toml").write_text('[profile.default]\nsrc = "test"\nlibs = ["lib"]\noptimizer = true\nevm_version = "cancun"\n')
        subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/foundry-rs/forge-std", str(proj / "lib" / "forge-std")], check=True)
        p = subprocess.run(["forge", "test", "--root", str(proj), "--fuzz-runs", "2000"], capture_output=True, text=True, check=False)
        check(p.returncode == 0 and "5 passed" in p.stdout, "forge: real-address tests pass on two builds of the same code")
    print(f"\n{'FAILED: ' + str(len(FAILS)) if FAILS else 'all passed'} (work dir {tmp})")
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
