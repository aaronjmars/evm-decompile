"""Shared helpers for the matching-decompilation kit (stdlib only).

Other kit scripts load this file by path (they run with `python3 -I`, which
drops the script directory from sys.path), see `load_evmkit()` in each script.
"""

from __future__ import annotations

import difflib
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

CHAINS: dict[str, int] = {
    "ethereum": 1, "mainnet": 1, "eth": 1, "sepolia": 11155111, "optimism": 10, "op": 10, "bsc": 56,
    "gnosis": 100, "polygon": 137, "matic": 137, "base": 8453, "arbitrum": 42161, "arb": 42161,
    "avalanche": 43114, "avax": 43114, "linea": 59144, "scroll": 534352, "blast": 81457,
}


def chain_id_of(chain: str) -> int:
    """Chain id from a number or a common name (base, ethereum, optimism, arbitrum, polygon, ...)."""
    c = chain.strip().lower()
    if c.isdigit():
        return int(c)
    if c in CHAINS:
        return CHAINS[c]
    raise SystemExit(f"unknown chain name {chain!r}: pass the numeric chain id, or leave it out to use the RPC's chain")


class RpcError(RuntimeError):
    """A failed JSON-RPC call. The message names the host only, never the URL (it may hold an API key)."""


def rpc(url: str, method: str, params: list):
    """One JSON-RPC call. Raises RpcError; the message never contains the URL."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": "evm-decompile"})
    host = urlparse(url).hostname
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            res = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise RpcError(f"rpc {method} failed at {host}: HTTP {e.code}") from None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise RpcError(f"rpc {method} failed at {host}: {type(e).__name__}") from None
    if "error" in res:
        raise RpcError(f"rpc {method} error at {host}: {str(res['error'])[:200]}")
    return res["result"]


_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
    0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
_PI = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]
_M64 = (1 << 64) - 1


def _keccak_f(st: list[int]) -> None:
    for rc in _RC:
        bc = [st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20] for i in range(5)]
        for i in range(5):
            t = bc[(i + 4) % 5] ^ (((bc[(i + 1) % 5] << 1) | (bc[(i + 1) % 5] >> 63)) & _M64)
            for j in range(0, 25, 5):
                st[j + i] ^= t
        t = st[1]
        for i in range(24):
            j = _PI[i]
            nxt = st[j]
            st[j] = ((t << _ROT[i]) | (t >> (64 - _ROT[i]))) & _M64
            t = nxt
        for j in range(0, 25, 5):
            row = st[j:j + 5]
            for i in range(5):
                st[j + i] = row[i] ^ ((~row[(i + 1) % 5] & _M64) & row[(i + 2) % 5])
        st[0] ^= rc


def _keccak256_pure(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += b"\x00" * (-len(padded) % rate)
    padded[-1] |= 0x80
    st = [0] * 25
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(padded[off + 8 * i:off + 8 * i + 8], "little")
        _keccak_f(st)
    return b"".join(st[i].to_bytes(8, "little") for i in range(4))


try:
    from Crypto.Hash import keccak as _pycrypto_keccak  # type: ignore
except ImportError:
    _pycrypto_keccak = None

HAS_FAST_KECCAK = _pycrypto_keccak is not None


def warn_slow_keccak() -> None:
    """Loud stderr warning for hash-heavy scripts. `python3 -I` ignores the user site, so `pip install --user` is not seen."""
    if HAS_FAST_KECCAK:
        return
    import sys

    print(
        "WARNING: pycryptodome is not importable under this python3 -I, so keccak is the pure-Python fallback (~20k/s, about\n"
        "25x slower). `python3 -I` ignores the user site: install it system-wide (vm_setup.sh does: sudo pip install\n"
        "--break-system-packages pycryptodome), check with `python3 -I -c 'import Crypto'`. For big searches use selector_brute_simd.",
        file=sys.stderr,
    )


def keccak256(data: bytes) -> bytes:
    """Ethereum keccak256. Uses pycryptodome when installed (fast), else a pure-Python fallback (slow)."""
    if _pycrypto_keccak is None:
        return _keccak256_pure(data)
    k = _pycrypto_keccak.new(digest_bits=256)
    k.update(data)
    return k.digest()


def selector_of(sig: str) -> int:
    return int.from_bytes(keccak256(sig.encode())[:4], "big")

OPS: dict[int, str] = {
    0x00: "STOP", 0x01: "ADD", 0x02: "MUL", 0x03: "SUB", 0x04: "DIV", 0x05: "SDIV",
    0x06: "MOD", 0x07: "SMOD", 0x08: "ADDMOD", 0x09: "MULMOD", 0x0A: "EXP",
    0x0B: "SIGNEXTEND", 0x10: "LT", 0x11: "GT", 0x12: "SLT", 0x13: "SGT", 0x14: "EQ",
    0x15: "ISZERO", 0x16: "AND", 0x17: "OR", 0x18: "XOR", 0x19: "NOT", 0x1A: "BYTE",
    0x1B: "SHL", 0x1C: "SHR", 0x1D: "SAR", 0x1E: "CLZ", 0x20: "KECCAK256",
    0x30: "ADDRESS", 0x31: "BALANCE", 0x32: "ORIGIN", 0x33: "CALLER", 0x34: "CALLVALUE",
    0x35: "CALLDATALOAD", 0x36: "CALLDATASIZE", 0x37: "CALLDATACOPY", 0x38: "CODESIZE",
    0x39: "CODECOPY", 0x3A: "GASPRICE", 0x3B: "EXTCODESIZE", 0x3C: "EXTCODECOPY",
    0x3D: "RETURNDATASIZE", 0x3E: "RETURNDATACOPY", 0x3F: "EXTCODEHASH",
    0x40: "BLOCKHASH", 0x41: "COINBASE", 0x42: "TIMESTAMP", 0x43: "NUMBER",
    0x44: "PREVRANDAO", 0x45: "GASLIMIT", 0x46: "CHAINID", 0x47: "SELFBALANCE",
    0x48: "BASEFEE", 0x49: "BLOBHASH", 0x4A: "BLOBBASEFEE",
    0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x53: "MSTORE8", 0x54: "SLOAD",
    0x55: "SSTORE", 0x56: "JUMP", 0x57: "JUMPI", 0x58: "PC", 0x59: "MSIZE", 0x5A: "GAS",
    0x5B: "JUMPDEST", 0x5C: "TLOAD", 0x5D: "TSTORE", 0x5E: "MCOPY", 0x5F: "PUSH0",
    0xF0: "CREATE", 0xF1: "CALL", 0xF2: "CALLCODE", 0xF3: "RETURN", 0xF4: "DELEGATECALL",
    0xF5: "CREATE2", 0xFA: "STATICCALL", 0xFD: "REVERT", 0xFE: "INVALID", 0xFF: "SELFDESTRUCT",
}
for _i in range(1, 33):
    OPS[0x5F + _i] = f"PUSH{_i}"
for _i in range(1, 17):
    OPS[0x7F + _i] = f"DUP{_i}"
    OPS[0x8F + _i] = f"SWAP{_i}"
for _i in range(5):
    OPS[0xA0 + _i] = f"LOG{_i}"


def read_hex(src: str) -> bytes:
    """Hex string or path to a file holding hex (0x prefix and whitespace ok)."""
    text = src
    if len(src) < 1024:  # a long string is hex itself, never a path
        try:
            if Path(src).is_file():
                text = Path(src).read_text()
        except OSError:
            pass
    text = re.sub(r"\s+", "", text)
    if text.startswith(("0x", "0X")):
        text = text[2:]
    return bytes.fromhex(text)


def _cbor_item(b: bytes, i: int):
    """Tiny CBOR decoder: enough for solc metadata (maps, text, bytes, bool, uint)."""
    head = b[i]
    major, info = head >> 5, head & 31
    i += 1
    if info < 24:
        val = info
    elif info == 24:
        val = b[i]
        i += 1
    elif info == 25:
        val = int.from_bytes(b[i:i + 2], "big")
        i += 2
    elif info == 26:
        val = int.from_bytes(b[i:i + 4], "big")
        i += 4
    else:
        raise ValueError("unsupported cbor")
    if major == 0:
        return val, i
    if major == 2:
        return b[i:i + val].hex(), i + val
    if major == 3:
        return b[i:i + val].decode(), i + val
    if major == 5:
        out = {}
        for _ in range(val):
            k, i = _cbor_item(b, i)
            v, i = _cbor_item(b, i)
            out[k] = v
        return out, i
    if major == 7:
        return {20: False, 21: True, 22: None}.get(info, val), i
    raise ValueError("unsupported cbor major")


def split_metadata(code: bytes) -> tuple[bytes, bytes, dict | None]:
    """(body, metadata_trailer_incl_length, decoded_cbor). No valid trailer -> (code, b'', None)."""
    if len(code) < 3:
        return code, b"", None
    n = int.from_bytes(code[-2:], "big")
    if n == 0 or n + 2 > len(code):
        return code, b"", None
    cbor = code[-2 - n:-2]
    try:
        obj, end = _cbor_item(cbor, 0)
        if end != len(cbor) or not isinstance(obj, dict):
            return code, b"", None
    except (ValueError, IndexError, UnicodeDecodeError):
        return code, b"", None
    solc = obj.get("solc")
    if isinstance(solc, str) and re.fullmatch(r"[0-9a-f]{6}", solc):
        # solc >= 0.5.9 stores the version as 3 raw bytes (our decoder hex-encodes bytes)
        v = bytes.fromhex(solc)
        obj["solc"] = f"{v[0]}.{v[1]}.{v[2]}"
    return code[:-2 - n], code[-2 - n:], obj


def disasm(code: bytes) -> list[tuple[int, int, str, bytes]]:
    """[(pc, opcode, name, immediate)]."""
    out, pc = [], 0
    while pc < len(code):
        op = code[pc]
        name = OPS.get(op, f"UNKNOWN_0x{op:02x}")
        n = op - 0x5F if 0x60 <= op <= 0x7F else 0
        out.append((pc, op, name, code[pc + 1:pc + 1 + n]))
        pc += 1 + n
    return out


def fmt_ins(ins: tuple[int, int, str, bytes]) -> str:
    pc, _op, name, imm = ins
    return f"{pc:04x}: {name}" + (f" 0x{imm.hex()}" if imm else "")


def mask_ranges(code: bytes, ranges: list[tuple[int, int]], base: int = 0) -> bytes:
    """Zero out [start, start+length) ranges (shifted by base). Used for immutables."""
    b = bytearray(code)
    for start, length in ranges:
        s = start + base
        for k in range(s, min(s + length, len(b))):
            b[k] = 0
    return bytes(b)


def mask_library_self(tb: bytes, cb: bytes) -> tuple[bytes, bytes]:
    """A deployed library starts `PUSH20 <its own address>` (the not-delegatecalled guard). The compiled code holds 20 zero
    bytes there and the live code the real address, so zero both. No effect unless the compiled side starts 0x73 + 20 zeros."""
    if len(tb) >= 21 and len(cb) >= 21 and tb[0] == 0x73 and cb[0] == 0x73 and cb[1:21] == bytes(20):
        return tb[:1] + bytes(20) + tb[21:], cb
    return tb, cb


def immutable_ranges(immutable_refs: dict | None) -> list[tuple[int, int]]:
    """solc `immutableReferences` ({astId: [{start, length}]}) -> [(start, length)]."""
    out = []
    for refs in (immutable_refs or {}).values():
        for r in refs:
            out.append((r["start"], r["length"]))
    return out


def lcp(a: bytes, b: bytes) -> int:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    return i


def similarity(a: bytes, b: bytes) -> float:
    """Percent of bytes in matching blocks, 2*M/T (difflib). 100.0 only if identical."""
    if a == b:
        return 100.0
    if not a or not b:
        return 0.0
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    m = sum(x.size for x in sm.get_matching_blocks())
    return round(200.0 * m / (len(a) + len(b)), 2)


def dispatcher_map(code: bytes) -> dict[int, int]:
    """selector -> jump destination for the standard `PUSH4 sel; EQ|(DUP2 EQ); PUSH2 dest; JUMPI` pattern."""
    ins = disasm(code)
    out: dict[int, int] = {}
    for i, (_pc, _op, name, imm) in enumerate(ins):
        if name == "PUSH4" and i + 3 < len(ins):
            window = [x[2] for x in ins[i + 1:i + 4]]
            if window[0] in ("EQ", "DUP2") and "JUMPI" in window:
                for x in ins[i + 1:i + 4]:
                    if x[2].startswith("PUSH") and x[3]:
                        out.setdefault(int.from_bytes(imm, "big"), int.from_bytes(x[3], "big"))
    return out


def push4_selectors(code: bytes) -> dict[int, list[int]]:
    """4-byte constants (error ids, call selectors) -> pcs. Solc often emits `PUSH4 v PUSH1 n SHL` with n != 0xe0
    (the low bits of v already shifted in): the real selector is then (v << (n - 0xe0)) & 0xffffffff."""
    ins = disasm(code)
    out: dict[int, list[int]] = {}
    for i, (pc, _op, name, imm) in enumerate(ins):
        if name != "PUSH4":
            continue
        v = int.from_bytes(imm, "big")
        if i + 2 < len(ins) and ins[i + 1][2] == "PUSH1" and ins[i + 2][2] == "SHL":
            n = ins[i + 1][3][0] if ins[i + 1][3] else 0
            if n >= 0xE0:
                v = (v << (n - 0xE0)) & 0xFFFFFFFF
            elif n:
                continue  # shifted into a lower position: not a selector
        out.setdefault(v, []).append(pc)
    return out


_META_KEYS = (b"\x64ipfs", b"\x65bzzr0", b"\x65bzzr1")


def mask_embedded_metadata(code: bytes) -> bytes:
    """Zero every solc CBOR metadata block (map + 2-byte length) wherever it sits. In creation code the runtime's block
    is mid-code when solc appends data after the runtime, so a tail-only strip misses it."""
    b = bytearray(code)
    for key in _META_KEYS:
        start = 0
        while (k := code.find(key, start)) > 0:
            start = k + 1
            m = k - 1  # CBOR map header (0xa1..0xa5) right before the first key
            if not 0xA1 <= code[m] <= 0xA5:
                continue
            try:
                obj, end = _cbor_item(code, m)
            except (ValueError, IndexError, UnicodeDecodeError):
                continue
            if isinstance(obj, dict) and end + 2 <= len(code) and int.from_bytes(code[end:end + 2], "big") == end - m:
                b[m:end + 2] = bytes(end + 2 - m)
    return bytes(b)


def jdump(obj, path: str | None = None) -> str:
    s = json.dumps(obj, indent=2, sort_keys=False)
    if path:
        Path(path).write_text(s + "\n")
    return s


def split_creation(init: bytes, runtime: bytes) -> dict:
    """Locate the runtime inside initcode. creation = everything up to its end; the rest = ctor args."""
    idx = init.find(runtime)
    exact = idx >= 0
    if not exact and len(runtime) > 21 and runtime[0] == 0x73:
        # deployed library: the live code starts PUSH20 <own address>, the initcode template holds 20 zero bytes there
        zeroed = b"\x73" + bytes(20) + runtime[21:]
        idx = init.find(zeroed)
        exact = idx >= 0
    if not exact:
        # runtime with immutables differs from the embedded template: anchor on the first 24 bytes
        idx = init.find(runtime[:24])
    if idx < 0:
        return {"found": False}
    end = idx + len(runtime)
    # solc reads ctor args with PUSH1/PUSH2 <creation size> CODESIZE SUB: trust that boundary over the runtime end,
    # since solc may append constructor-only data (e.g. a CODECOPYd constant) after the runtime.
    for op, w in ((0x61, 2), (0x60, 1)):
        for i in range(min(idx, len(init)) - w - 2, -1, -1):
            if init[i] == op and init[i + w + 1] == 0x38 and init[i + w + 2] == 0x03:
                size = int.from_bytes(init[i + 1 : i + 1 + w], "big")
                if end <= size <= len(init):
                    end = size
                break
        else:
            continue
        break
    return {
        "found": True,
        "exact_runtime_embedded": exact,
        "runtime_offset_in_creation": idx,
        "creation_len": end,
        "constructor_args_hex": init[end:].hex(),
        "constructor_args_len": len(init) - end,
        "creation_code_hex_len": end * 2,
    }
