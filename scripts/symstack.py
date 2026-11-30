"""Stack-aware symbolic reader: follows paths through runtime or creation code with a named value in every stack slot.

usage (runtime, one function):
    python3 -I symstack.py CODE.hex --sig 'transfer(address,uint256)'   [--selector 0xa9059cbb] [--nargs 8]
usage (runtime, from any pc, e.g. an internal helper; missing stack slots become in0, in1, ...):
    python3 -I symstack.py CODE.hex --entry 0x2c3 [--trace]
usage (creation / init code: constructor params to storage slots and immutables):
    python3 -I symstack.py creation.noargs.hex --creation [--ctor-args ctor_args.hex | --ctor-words 4] [--imm-refs best.immutables.json]

Values are expressions: arg0..argN (calldata words or constructor params), caller, callvalue, S[slot] (storage),
map0x3[caller] (mapping entry: keccak(key . slot)), mem[0x..], ret1 (external call results), in0.. (stack slots that
were already there at --entry). Concrete values fold. Every JUMPI on a symbolic condition forks the path.

Internal calls are found from the solc calling convention (a return label pushed before the args, then PUSH fn JUMP),
and shown as calls: a helper with no side effects (no SSTORE, LOG, external call) is folded into one line
`name(args) = results`, so abi_decode / checked_add / cleanup helpers read like calls. Helpers that revert with a
Panic code or read calldata get a name (checked_math@0x2c3, abi_decode@0x1a0); `--names '{"0x2c3":"mulDiv"}'` adds yours.

Output: one block per path that does not revert (conditions taken, SSTORE, LOG, external CALL, internal calls,
the end), then one line per reverting path. `--trace` prints every op with the top stack slots. `--json F` writes paths
and, with --creation, a `param_map` (each constructor param -> the slots and immutable offsets its value reaches):
the param order of a constructor with several equal-valued address args is read from that, not from the values.

This is a reader, not a verifier: memory writes at symbolic offsets are ignored, loops are cut after --loop visits.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path


def load_evmkit():
    spec = importlib.util.spec_from_file_location("evmkit", Path(__file__).resolve().parent / "evmkit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


K = load_evmkit()

M256 = (1 << 256) - 1
EXPR_CAP = 220
EFFECTS = {"sstore", "log", "xcall", "tstore", "create", "selfdestruct"}
PANICS = {
    0x01: "assert", 0x11: "checked_math", 0x12: "checked_div", 0x21: "enum_check", 0x22: "storage_bytes",
    0x31: "pop_empty", 0x32: "index_check", 0x41: "alloc", 0x51: "fnptr_zero",
}


class V:
    """A stack value: concrete int `c`, and/or a name `e`. `lab` marks a pushed jump label (return address)."""

    __slots__ = ("c", "e", "ismap", "lab")

    def __init__(self, c: int | None = None, e: str | None = None, lab: bool = False, ismap: bool = False):
        self.c = c if c is None else c & M256
        self.e = e if e is None or len(e) <= EXPR_CAP else e[: EXPR_CAP - 3] + "..."
        self.lab = lab
        self.ismap = ismap

    def __str__(self) -> str:
        if self.e is not None:
            return self.e
        return hexs(self.c)


def hexs(c: int) -> str:
    return str(c) if c < 10 else hex(c)


def to_signed(x: int) -> int:
    return x - (1 << 256) if x >> 255 else x


def concrete(op: str, a: int, b: int, c: int = 0) -> int:
    if op == "ADD":
        return a + b
    if op == "MUL":
        return a * b
    if op == "SUB":
        return a - b
    if op == "DIV":
        return a // b if b else 0
    if op == "SDIV":
        if not b:
            return 0
        sa, sb = to_signed(a), to_signed(b)
        q = abs(sa) // abs(sb)
        return -q if (sa < 0) != (sb < 0) else q
    if op == "MOD":
        return a % b if b else 0
    if op == "SMOD":
        if not b:
            return 0
        sa, sb = to_signed(a), to_signed(b)
        r = abs(sa) % abs(sb)
        return -r if sa < 0 else r
    if op == "EXP":
        return pow(a, b, 1 << 256)
    if op == "SIGNEXTEND":
        if a >= 31:
            return b
        bit = 8 * a + 7
        mask = (1 << (bit + 1)) - 1
        return (b | (M256 ^ mask)) if (b >> bit) & 1 else (b & mask)
    if op == "LT":
        return int(a < b)
    if op == "GT":
        return int(a > b)
    if op == "SLT":
        return int(to_signed(a) < to_signed(b))
    if op == "SGT":
        return int(to_signed(a) > to_signed(b))
    if op == "EQ":
        return int(a == b)
    if op == "AND":
        return a & b
    if op == "OR":
        return a | b
    if op == "XOR":
        return a ^ b
    if op == "BYTE":
        return (b >> (8 * (31 - a))) & 0xFF if a < 32 else 0
    if op == "SHL":
        return b << a if a < 256 else 0
    if op == "SHR":
        return b >> a if a < 256 else 0
    if op == "SAR":
        return (to_signed(b) >> min(a, 255)) & M256
    if op == "ADDMOD":
        return (a + b) % c if c else 0
    if op == "MULMOD":
        return (a * b) % c if c else 0
    raise ValueError(op)


BINARY = {"ADD", "MUL", "SUB", "DIV", "SDIV", "MOD", "SMOD", "EXP", "SIGNEXTEND", "LT", "GT", "SLT", "SGT", "EQ",
          "AND", "OR", "XOR", "BYTE", "SHL", "SHR", "SAR"}
NULLARY = {"ADDRESS": "this", "ORIGIN": "origin", "CALLER": "caller", "GASPRICE": "gasprice", "COINBASE": "coinbase",
           "TIMESTAMP": "timestamp", "NUMBER": "number", "PREVRANDAO": "prevrandao", "GASLIMIT": "gaslimit",
           "CHAINID": "chainid", "SELFBALANCE": "selfbalance", "BASEFEE": "basefee", "BLOBBASEFEE": "blobbasefee",
           "MSIZE": "msize", "GAS": "gas"}
UNARY = {"BALANCE": "balance", "EXTCODESIZE": "extcodesize", "EXTCODEHASH": "extcodehash", "BLOCKHASH": "blockhash",
         "BLOBHASH": "blobhash", "CLZ": "clz"}


def mask_name(m: int) -> str | None:
    if m == (1 << 160) - 1:
        return "address"
    if m and m & (m + 1) == 0 and m.bit_length() % 8 == 0 and m.bit_length() < 256:
        return f"uint{m.bit_length()}"
    return None


def binop(op: str, a: V, b: V) -> V:
    if a.c is not None and b.c is not None and a.e is None and b.e is None:
        return V(concrete(op, a.c, b.c))
    if a.c is not None and b.c is not None and op not in ("EQ",):
        # both concrete but named (e.g. a mapping slot hash): keep the value, drop the name for arithmetic
        return V(concrete(op, a.c, b.c))
    ca = a.c if a.e is None else None
    cb = b.c if b.e is None else None
    if op in ("EQ", "SUB", "XOR", "LT", "GT", "SLT", "SGT") and (
        a is b or (a.e is not None and a.e == b.e and a.e not in ("gas", "msize") and not a.e.endswith("..."))
    ):
        return V(1 if op == "EQ" else 0)
    if op in ("ADD", "OR", "XOR"):
        if ca == 0:
            return b
        if cb == 0:
            return a
    if op == "SUB" and cb == 0:
        return a
    if op == "MUL":
        if ca == 1:
            return b
        if cb == 1:
            return a
        if 0 in (ca, cb):
            return V(0)
    if op == "AND":
        if 0 in (ca, cb):
            return V(0)
        for m, x in ((ca, b), (cb, a)):
            if m == M256:
                return x
            name = mask_name(m) if m is not None else None
            if name:
                s = str(x)
                return x if s.startswith(name + "(") else V(e=f"{name}({s})")
    if op in ("SHL", "SHR") and ca == 0:
        return b
    if op == "SHR" and ca == 0xE0 and b.e == "cd[0]":
        return V(e="selector")
    return V(e=f"{op.lower()}({a}, {b})")


def iszero(a: V) -> V:
    if a.c is not None and a.e is None:
        return V(int(a.c == 0))
    s = str(a)
    if s.startswith("iszero(") and s.endswith(")"):
        return V(e=f"bool({s[7:-1]})")
    if s.startswith("bool(") and s.endswith(")"):
        return V(e=f"iszero({s[5:-1]})")
    return V(e=f"iszero({s})")


def negate(cond: str) -> str:
    if cond.startswith("iszero(") and cond.endswith(")"):
        return cond[7:-1]
    if cond.startswith("bool(") and cond.endswith(")"):
        return f"iszero({cond[5:-1]})"
    return f"iszero({cond})"


class State:
    def __init__(self):
        self.pc = 0
        self.stack: list[V] = []
        self.mem: list[tuple] = []  # ordered writes
        self.store: dict[str, V] = {}
        self.tstore: dict[str, V] = {}
        self.events: list[tuple] = []  # (kind, depth, pc, payload)
        self.frames: list[dict] = []
        self.visits: dict[tuple, int] = {}
        self.steps = 0
        self.ext = 0  # in0.. counter for slots below the entry stack
        self.ncall = 0
        self.last_rd: int | None = None

    def fork(self) -> State:
        s = State.__new__(State)
        s.pc = self.pc
        s.stack = list(self.stack)
        s.mem = list(self.mem)
        s.store = dict(self.store)
        s.tstore = dict(self.tstore)
        s.events = list(self.events)
        s.frames = [dict(f) for f in self.frames]
        s.visits = dict(self.visits)
        s.steps = self.steps
        s.ext = self.ext
        s.ncall = self.ncall
        s.last_rd = self.last_rd
        return s

    def need(self, k: int) -> None:
        while len(self.stack) < k:
            self.stack.insert(0, V(e=f"in{self.ext}"))
            self.ext += 1
            for f in self.frames:
                f["base"] += 1

    def pop(self) -> V:
        self.need(1)
        return self.stack.pop()


class Machine:
    def __init__(self, code: bytes, args: argparse.Namespace, creation_len: int | None):
        self.code = code
        self.a = args
        self.creation_len = creation_len  # creation mode: bytes from here on are constructor args
        self.ins = {pc: (op, name, imm) for pc, op, name, imm in K.disasm(code)}
        self.jumpdests = {pc for pc, (op, _n, _i) in self.ins.items() if op == 0x5B}
        self.paths: list[State] = []
        self.ends: list[tuple[State, str, str]] = []
        self.fn_facts: dict[int, dict] = {}
        self.trace_lines: list[str] = []
        self.imm_starts: set[int] = set()
        if args.imm_refs and creation_len is None:
            self.imm_starts = {s for s, _ln in K.immutable_ranges(json.loads(Path(args.imm_refs).read_text()))}

    # memory -------------------------------------------------------------------------------------------------
    def code_word(self, off: int) -> V:
        if self.creation_len is not None and off >= self.creation_len:
            rel = off - self.creation_len
            if rel % 32 == 0:
                return V(e=f"arg{rel // 32}")
            return V(e=f"ctorbytes[{hexs(rel)}]")
        chunk = self.code[off:off + 32]
        return V(int.from_bytes(chunk + bytes(32 - len(chunk)), "big"))

    def mload(self, st: State, o: V) -> V:
        if o.c is None:
            return V(e=f"mem[{o}]")
        off = o.c
        for w in reversed(st.mem):
            kind = w[0]
            if kind == "w":
                woff, val = w[1], w[2]
                if woff == off:
                    return val
                if woff < off + 32 and off < woff + 32:
                    break
            elif kind == "b":
                if off <= w[1] < off + 32:
                    break
            else:  # region copies: (kind, dst, src, length, tag)
                dst, src, ln = w[1], w[2], w[3]
                if dst <= off and off + 32 <= dst + ln:
                    s = src + off - dst
                    if kind == "cc":
                        return self.code_word(s)
                    if kind == "cd":
                        return self.cdload(st, V(s))
                    if kind == "rd":
                        return V(e=f"{w[4]}[{hexs(s)}]")
                    break
                if dst < off + 32 and off < dst + ln:
                    break
        else:
            return V(0)  # never written: fresh memory is zero
        return V(e=f"mem[{hexs(off)}]")

    def mem_words(self, st: State, o: V, ln: V) -> list[V] | None:
        if o.c is None or ln.c is None or ln.c % 32 or ln.c > 32 * 16:
            return None
        return [self.mload(st, V(o.c + 32 * i)) for i in range(ln.c // 32)]

    def cdload(self, st: State, o: V) -> V:
        if self.creation_len is not None:
            return V(0)
        if o.c is None:
            return V(e=f"cd[{o}]")
        if o.c == 0 and self.a.selector is not None:
            return V(self.a.selector << 224)
        if o.c >= 4 and (o.c - 4) % 32 == 0:
            return V(e=f"arg{(o.c - 4) // 32}")
        return V(e=f"cd[{hexs(o.c)}]")

    # events -------------------------------------------------------------------------------------------------
    def emit(self, st: State, kind: str, text: str, **extra) -> None:
        st.events.append((kind, len(st.frames), st.pc, text, extra))
        if st.frames and kind in EFFECTS:
            for f in st.frames:
                f["effects"] = True

    def fact(self, fn: int) -> dict:
        return self.fn_facts.setdefault(fn, {"panics": set(), "calldata": False, "calls": 0})

    def head4(self, st: State, off: int) -> int | None:
        """The 4 bytes at mem[off] when concrete (a selector), even if later writes overlap the rest of that word."""
        for w in reversed(st.mem):
            kind = w[0]
            if kind == "w":
                woff, val = w[1], w[2]
                if woff <= off and off + 4 <= woff + 32:
                    if val.c is None or val.e is not None:
                        return None
                    return (val.c >> (8 * (28 - (off - woff)))) & 0xFFFFFFFF
                if woff < off + 4 and off < woff + 32:
                    return None
            elif kind == "b":
                if off <= w[1] < off + 4:
                    return None
            else:
                dst, src, ln = w[1], w[2], w[3]
                if dst <= off and off + 4 <= dst + ln and kind == "cc":
                    s = src + off - dst
                    return int.from_bytes(self.code[s:s + 4].ljust(4, b"\0"), "big")
                if dst < off + 4 and off < dst + ln:
                    return None
        return 0

    def revert_text(self, st: State, o: V, ln: V) -> str:
        if ln.c == 0:
            return "REVERT()"
        sel = self.head4(st, o.c) if o.c is not None else None
        if sel is not None:
            if sel == 0x4E487B71:
                code = self.mload(st, V(o.c + 4))
                return f"REVERT Panic({code})"
            if sel == 0x08C379A0:
                return "REVERT Error(string)"
            return f"REVERT error 0x{sel:08x}"
        return f"REVERT(len {ln})"

    def call_text(self, st: State, name: str, to: V, val: V | None, io: V, il: V) -> str:
        sel = ""
        args: list[str] = []
        if io.c is not None:
            h = self.head4(st, io.c)
            if h is not None:
                sel = f"0x{h:08x}"
            else:
                sel = str(self.mload(st, io))
            if il.c is not None and il.c > 4:
                for k in range((il.c - 4 + 31) // 32)[:8]:
                    args.append(str(self.mload(st, V(io.c + 4 + 32 * k))))
        v = f", value={val}" if val is not None and not (val.c == 0 and val.e is None) else ""
        return f"{name} {to} {sel}({', '.join(args)}){v}"

    # run ----------------------------------------------------------------------------------------------------
    def run(self, entry: int) -> None:
        st0 = State()
        st0.pc = entry
        todo = [st0]
        while todo:
            if len(self.ends) >= self.a.max_paths:
                self.ends.append((todo.pop(), "CUT", "max paths reached"))
                todo.clear()
                break
            st = todo.pop()
            todo.extend(self.step_path(st))

    def end(self, st: State, kind: str, text: str) -> None:
        self.emit(st, "end", text)
        if kind == "REVERT" and st.frames:
            m = re.search(r"Panic\((0x[0-9a-f]+|\d+)\)", text)
            fn = st.frames[-1]["fn"]
            if m:
                self.fact(fn)["panics"].add(int(m.group(1), 0))
        self.ends.append((st, kind, text))

    def step_path(self, st: State) -> list[State]:
        while True:
            st.steps += 1
            if st.steps > self.a.max_steps:
                self.end(st, "CUT", f"CUT at {st.pc:#x}: step budget")
                return []
            got = self.ins.get(st.pc)
            if got is None:
                self.end(st, "STOP", "STOP (end of code)")
                return []
            op, name, imm = got
            if self.a.trace:
                top = ", ".join(str(x) for x in reversed(st.stack[-self.a.trace_depth:]))
                ind = "  " * len(st.frames)
                self.trace_lines.append(f"{ind}{st.pc:04x}: {name}" + (f" 0x{imm.hex()}" if imm else "") + f"    [{top}]")
            nxt = st.pc + 1 + len(imm)
            if 0x60 <= op <= 0x7F or op == 0x5F:
                c = int.from_bytes(imm, "big") if imm else 0
                if st.pc + 1 in self.imm_starts:
                    st.stack.append(V(e=f"immutable@{st.pc + 1:#x}"))
                else:
                    st.stack.append(V(c, lab=c in self.jumpdests and len(imm) <= 4 and c > 0))
            elif 0x80 <= op <= 0x8F:
                n = op - 0x7F
                st.need(n)
                st.stack.append(st.stack[-n])
            elif 0x90 <= op <= 0x9F:
                n = op - 0x8F
                st.need(n + 1)
                st.stack[-1], st.stack[-1 - n] = st.stack[-1 - n], st.stack[-1]
            elif name == "JUMPDEST":
                key = (st.pc, tuple(id(f["ret"]) for f in st.frames))
                st.visits[key] = st.visits.get(key, 0) + 1
                if st.visits[key] > self.a.loop:
                    self.end(st, "CUT", f"CUT at {st.pc:#x}: loop visited {self.a.loop}x")
                    return []
            elif name in BINARY:
                x, y = st.pop(), st.pop()
                st.stack.append(binop(name, x, y))
            elif name in ("ADDMOD", "MULMOD"):
                x, y, z = st.pop(), st.pop(), st.pop()
                if all(v.c is not None and v.e is None for v in (x, y, z)):
                    st.stack.append(V(concrete(name, x.c, y.c, z.c)))
                else:
                    st.stack.append(V(e=f"{name.lower()}({x}, {y}, {z})"))
            elif name == "ISZERO":
                st.stack.append(iszero(st.pop()))
            elif name == "NOT":
                x = st.pop()
                st.stack.append(V(M256 ^ x.c) if x.c is not None and x.e is None else V(e=f"not({x})"))
            elif name in NULLARY:
                if name == "ADDRESS" and self.a.address is not None:
                    st.stack.append(V(self.a.address))
                else:
                    st.stack.append(V(e=NULLARY[name]))
            elif name in UNARY:
                st.stack.append(V(e=f"{UNARY[name]}({st.pop()})"))
            elif name == "CALLVALUE":
                st.stack.append(V(e="callvalue") if self.a.callvalue == "sym" else V(int(self.a.callvalue, 0)))
            elif name == "CALLDATASIZE":
                if self.creation_len is not None:
                    st.stack.append(V(0))
                elif self.a.calldatasize is not None:
                    st.stack.append(V(self.a.calldatasize))
                else:
                    st.stack.append(V(e="calldatasize"))
            elif name == "CALLDATALOAD":
                if st.frames:
                    self.fact(st.frames[-1]["fn"])["calldata"] = True
                st.stack.append(self.cdload(st, st.pop()))
            elif name == "CODESIZE":
                st.stack.append(V(len(self.code)))
            elif name == "PC":
                st.stack.append(V(st.pc))
            elif name == "RETURNDATASIZE":
                st.stack.append(V(e=f"rdsize{st.last_rd}") if st.last_rd else V(0))
            elif name == "KECCAK256":
                o, ln = st.pop(), st.pop()
                st.stack.append(self.keccak(st, o, ln))
            elif name == "POP":
                st.pop()
            elif name == "MLOAD":
                st.stack.append(self.mload(st, st.pop()))
            elif name == "MSTORE":
                o, v = st.pop(), st.pop()
                if o.c is not None:
                    st.mem.append(("w", o.c, v))
                else:
                    self.emit(st, "note", f"mstore at symbolic offset {o} (not tracked)")
            elif name == "MSTORE8":
                o, v = st.pop(), st.pop()
                if o.c is not None:
                    st.mem.append(("b", o.c, v))
            elif name in ("CALLDATACOPY", "CODECOPY", "RETURNDATACOPY", "MCOPY"):
                d, s, ln = st.pop(), st.pop(), st.pop()
                if d.c is not None and s.c is not None and ln.c is not None:
                    kind = {"CALLDATACOPY": "cd", "CODECOPY": "cc", "RETURNDATACOPY": "rd", "MCOPY": "mc"}[name]
                    st.mem.append((kind, d.c, s.c, ln.c, f"ret{st.last_rd}"))
                elif d.c is not None:
                    # unknown source or length (e.g. returndata bubbled into a revert): everything from d on is opaque
                    st.mem.append(("mc", d.c, 0, ln.c if ln.c is not None else 1 << 24, ""))
            elif name == "EXTCODECOPY":
                for _ in range(4):
                    st.pop()
            elif name == "SLOAD":
                k = st.pop()
                key = str(k)
                st.stack.append(st.store.get(key) or (V(e=key) if k.ismap else V(e=f"S[{key}]")))
            elif name == "SSTORE":
                k, v = st.pop(), st.pop()
                st.store[str(k)] = v
                self.emit(st, "sstore", f"SSTORE {('' if k.ismap else 'S[')}{k}{'' if k.ismap else ']'} = {v}", slot=str(k), value=str(v))
            elif name == "TLOAD":
                k = st.pop()
                st.stack.append(st.tstore.get(str(k)) or V(e=f"T[{k}]"))
            elif name == "TSTORE":
                k, v = st.pop(), st.pop()
                st.tstore[str(k)] = v
                self.emit(st, "tstore", f"TSTORE T[{k}] = {v}")
            elif name.startswith("LOG"):
                n = int(name[3:])
                o, ln = st.pop(), st.pop()
                topics = [str(st.pop()) for _ in range(n)]
                words = self.mem_words(st, o, ln)
                data = ", ".join(str(w) for w in words) if words is not None else f"mem[{o}..+{ln}]"
                self.emit(st, "log", f"LOG{n} topics=[{', '.join(topics)}] data=({data})", topics=topics)
            elif name in ("CALL", "CALLCODE", "DELEGATECALL", "STATICCALL"):
                _gas, to = st.pop(), st.pop()
                val = st.pop() if name in ("CALL", "CALLCODE") else None
                io, il, _oo, _ol = st.pop(), st.pop(), st.pop(), st.pop()
                st.ncall += 1
                st.last_rd = st.ncall
                self.emit(st, "xcall", self.call_text(st, name, to, val, io, il) + f" -> ok{st.ncall}")
                if _oo.c is not None and _ol.c:
                    st.mem.append(("rd", _oo.c, 0, _ol.c, f"ret{st.ncall}"))
                st.stack.append(V(e=f"ok{st.ncall}"))
            elif name in ("CREATE", "CREATE2"):
                for _ in range(3 if name == "CREATE" else 4):
                    st.pop()
                st.ncall += 1
                self.emit(st, "create", f"{name} -> new{st.ncall}")
                st.stack.append(V(e=f"new{st.ncall}"))
            elif name == "JUMP":
                t = st.pop()
                r = self.jump(st, t, None)
                if r is None:
                    return []
                nxt = r
            elif name == "JUMPI":
                t, cond = st.pop(), st.pop()
                if cond.c is not None and cond.e is None:
                    if cond.c:
                        r = self.jump(st, t, None)
                        if r is None:
                            return []
                        nxt = r
                else:
                    other = st.fork()
                    other.pc = nxt
                    self.emit(other, "cond", f"if {negate(str(cond))}")
                    self.emit(st, "cond", f"if {cond}")
                    r = self.jump(st, t, None)
                    if r is None:
                        return [other]
                    st.pc = r
                    return [other, st]
            elif name == "STOP":
                self.end(st, "STOP", "STOP")
                return []
            elif name == "RETURN":
                o, ln = st.pop(), st.pop()
                words = self.mem_words(st, o, ln) if self.creation_len is None else None
                body = ", ".join(str(w) for w in words) if words is not None else f"mem[{o}..+{ln}]"
                self.end(st, "RETURN", f"RETURN ({body})")
                st.ret_region = (o.c, ln.c)
                return []
            elif name == "REVERT":
                o, ln = st.pop(), st.pop()
                self.end(st, "REVERT", self.revert_text(st, o, ln))
                return []
            elif name == "INVALID" or name.startswith("UNKNOWN"):
                self.end(st, "REVERT", f"{name} (invalid opcode)")
                return []
            elif name == "SELFDESTRUCT":
                self.emit(st, "selfdestruct", f"SELFDESTRUCT to {st.pop()}")
                self.end(st, "STOP", "SELFDESTRUCT")
                return []
            else:
                self.end(st, "CUT", f"CUT at {st.pc:#x}: unhandled {name}")
                return []
            st.pc = nxt

    def keccak(self, st: State, o: V, ln: V) -> V:
        words = self.mem_words(st, o, ln)
        if words is None:
            return V(e=f"keccak(mem[{o}..+{ln}])")
        if all(w.c is not None for w in words):
            h = int.from_bytes(K.keccak256(b"".join(w.c.to_bytes(32, "big") for w in words)), "big")
        else:
            h = None
        if len(words) == 2:
            key, slot = words
            if slot.ismap:
                return V(h, e=f"{slot}[{key}]", ismap=True)
            if slot.c is not None and slot.e is None:
                return V(h, e=f"map{hexs(slot.c)}[{key}]", ismap=True)
        if len(words) == 1 and words[0].c is not None and words[0].e is None:
            return V(h, e=f"keccak({hexs(words[0].c)})", ismap=True)  # dynamic array / string data slot
        return V(h, e=f"keccak({', '.join(str(w) for w in words)})")

    def jump(self, st: State, t: V, _unused) -> int | None:
        if t.c is None:
            self.end(st, "CUT", f"CUT at {st.pc:#x}: jump to symbolic {t}")
            return None
        if t.c not in self.jumpdests:
            self.end(st, "REVERT", f"bad jump to {t.c:#x}")
            return None
        # return from an internal call: the target is the return label pushed by some open frame
        for i in range(len(st.frames) - 1, -1, -1):
            if st.frames[i]["ret"] is t:
                f = st.frames[i]
                res = [str(x) for x in st.stack[f["base"]:]]
                eff = any(fr.get("effects") for fr in st.frames[i:])
                del st.frames[i:]
                st.events.append(("ret", len(st.frames), st.pc, "", {"fn": f["fn"], "args": f["args"], "res": res, "effects": eff}))
                return t.c
        # call: a return label still sits on the stack above the current frame's own return label
        lo = st.frames[-1]["base"] + 1 if st.frames else 0
        rets = {id(f["ret"]) for f in st.frames}
        for j in range(len(st.stack) - 1, lo - 1, -1):
            v = st.stack[j]
            if v.lab and id(v) not in rets and v.c != t.c:
                args = [str(x) for x in st.stack[j + 1:]]
                st.events.append(("call", len(st.frames), st.pc, "", {"fn": t.c, "args": args}))
                st.frames.append({"fn": t.c, "ret": v, "base": j, "args": args, "effects": False})
                self.fact(t.c)["calls"] += 1
                break
        return t.c

    # names --------------------------------------------------------------------------------------------------
    def fn_name(self, fn: int) -> str:
        user = self.a.names_map.get(fn)
        if user:
            return user
        f = self.fn_facts.get(fn, {})
        for code in sorted(f.get("panics", ())):
            if code in PANICS:
                return f"{PANICS[code]}@{fn:#x}"
        if f.get("calldata"):
            return f"abi_decode@{fn:#x}"
        return f"fn@{fn:#x}"


def render_path(m: Machine, st: State, end_text: str, max_depth: int) -> list[str]:
    """Events as an indented tree. A call whose body has no side effects and returns is folded to one line."""
    out: list[str] = []
    ev = st.events
    i = 0
    # pre-compute, for each call event index, the matching ret index (or None if the path ended inside)
    stack: list[int] = []
    match: dict[int, int | None] = {}
    for k, e in enumerate(ev):
        if e[0] == "call":
            stack.append(k)
        elif e[0] == "ret" and stack:
            match[stack.pop()] = k
    for k in stack:
        match[k] = None
    while i < len(ev):
        kind, depth, pc, text, extra = ev[i]
        ind = "  " * (depth + 1)
        if kind == "call":
            j = match.get(i)
            name = m.fn_name(extra["fn"])
            if j is not None and not ev[j][4]["effects"]:
                res = ev[j][4]["res"]
                out.append(f"{ind}{name}({', '.join(extra['args'])})" + (f" = {', '.join(res)}" if res else ""))
                i = j + 1
                continue
            if depth < max_depth:
                out.append(f"{ind}-> {name}({', '.join(extra['args'])})")
        elif kind == "ret":
            if depth < max_depth:
                res = extra["res"]
                out.append(f"{ind}<- {m.fn_name(extra['fn'])}" + (f" = {', '.join(res)}" if res else ""))
        elif kind == "end" or depth <= max_depth or kind in EFFECTS:
            out.append(f"{ind}{pc:04x} {text}")
        i += 1
    return out


def param_map(m: Machine, st: State, imm_names: dict[int, str]) -> dict:
    """Creation mode: which constructor param (argK) reaches which slot or immutable offset on the deploy path."""
    res: dict[str, dict] = {}
    sstores = []
    for kind, _d, pc, _text, extra in st.events:
        if kind == "sstore":
            args = sorted({int(x) for x in re.findall(r"\barg(\d+)\b", extra["value"])})
            sstores.append({"pc": pc, "slot": extra["slot"], "value": extra["value"], "args": args})
            for k in args:
                res.setdefault(f"arg{k}", {"slots": [], "immutables": []})["slots"].append(extra["slot"])
    imms = []
    region = getattr(st, "ret_region", (None, None))
    o, ln = region
    if o is not None and ln is not None:
        # the runtime was CODECOPYd to o; later word writes inside [o, o+ln) are the immutables
        copy_idx = max((n for n, w in enumerate(st.mem) if w[0] == "cc" and w[1] == o), default=-1)
        for w in st.mem[copy_idx + 1:]:
            if w[0] == "w" and o <= w[1] < o + ln:
                off = w[1] - o
                val = str(w[2])
                args = sorted({int(x) for x in re.findall(r"\barg(\d+)\b", val)})
                imms.append({"runtime_offset": off, "value": val, "args": args, "ast_id": imm_names.get(off)})
                for k in args:
                    res.setdefault(f"arg{k}", {"slots": [], "immutables": []})["immutables"].append(off)
    return {"param_map": dict(sorted(res.items(), key=lambda kv: int(kv[0][3:]))), "sstores": sstores, "immutables": imms}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("code", help="runtime or creation hex (or file)")
    ap.add_argument("--sig", help="function signature: sets --selector")
    ap.add_argument("--selector", type=lambda x: int(x, 16))
    ap.add_argument("--entry", type=lambda x: int(x, 0), default=0, help="start pc (default 0)")
    ap.add_argument("--nargs", type=int, default=8, help="calldata words after the selector (sets calldatasize)")
    ap.add_argument("--calldatasize", type=lambda x: int(x, 0))
    ap.add_argument("--callvalue", default="0", help="number, or 'sym' to fork on payable checks")
    ap.add_argument("--address", type=lambda x: int(x, 16), help="concrete address(this)")
    ap.add_argument("--creation", action="store_true", help="CODE is creation code without ctor args")
    ap.add_argument("--ctor-args", help="ctor args hex or file (only the length is used: params stay symbolic)")
    ap.add_argument("--ctor-words", type=int, help="number of 32-byte ctor arg words (default: from --ctor-args, else 8)")
    ap.add_argument("--imm-refs", help="best.immutables.json: runtime mode reads those PUSH32s as immutable@0x..; "
                    "creation mode names the immutable offsets by AST id")
    ap.add_argument("--names", default="{}", help='JSON {"0xPC": "name"} (or a file) for internal functions')
    ap.add_argument("--depth", type=int, default=6, help="max call depth shown expanded")
    ap.add_argument("--max-paths", type=int, default=400)
    ap.add_argument("--max-steps", type=int, default=20000)
    ap.add_argument("--loop", type=int, default=3, help="visits of one JUMPDEST per path (same call context)")
    ap.add_argument("--show-reverts", action="store_true", help="print reverting paths in full")
    ap.add_argument("--trace", action="store_true", help="print every op with the top stack slots (first path order)")
    ap.add_argument("--trace-depth", type=int, default=6)
    ap.add_argument("--keep-metadata", action="store_true")
    ap.add_argument("--json", help="write paths (and param_map in creation mode) to this file")
    a = ap.parse_args()
    if a.sig:
        a.selector = K.selector_of(a.sig)
    raw = Path(a.names).read_text() if len(a.names) < 512 and Path(a.names).is_file() else a.names
    a.names_map = {int(k, 0): v for k, v in json.loads(raw).items()}

    code = K.read_hex(a.code)
    creation_len = None
    if a.creation:
        creation_len = len(code)
        words = a.ctor_words
        if words is None:
            words = (len(K.read_hex(a.ctor_args)) + 31) // 32 if a.ctor_args else 8
        code = code + bytes(32 * words)
    elif not a.keep_metadata:
        code = K.split_metadata(code)[0]
    if a.calldatasize is None and a.selector is not None:
        a.calldatasize = 4 + 32 * a.nargs
    K.warn_slow_keccak()

    m = Machine(code, a, creation_len)
    m.run(a.entry)
    if a.trace:
        print("\n".join(m.trace_lines))
        print()

    ok = [(st, k, t) for st, k, t in m.ends if k != "REVERT"]
    bad = [(st, k, t) for st, k, t in m.ends if k == "REVERT"]
    seen: dict[tuple, int] = {}
    blocks = []
    for st, _k, t in ok if not a.show_reverts else m.ends:
        lines = render_path(m, st, t, a.depth)
        key = tuple(lines)
        if key in seen:
            seen[key] += 1
            continue
        seen[key] = 1
        blocks.append((lines, key))
    for n, (lines, key) in enumerate(blocks, 1):
        dup = f" (x{seen[key]} identical)" if seen[key] > 1 else ""
        print(f"path {n}{dup}:")
        print("\n".join(lines))
    if not a.show_reverts:
        print(f"\n{len(bad)} reverting paths:")
        for st, _k, t in bad:
            last = next((e[3] for e in reversed(st.events) if e[0] == "cond"), "")
            inside = f" in {m.fn_name(st.frames[-1]['fn'])}" if st.frames else ""
            print(f"  {st.pc:04x} {t}{inside}   {last}")
    cut = sum(1 for _s, k, _t in m.ends if k == "CUT")
    print(f"\n{len(m.ends)} paths: {len(ok) - cut} end normally, {len(bad)} revert, {cut} cut")

    out: dict = {"paths": [
        {"end": t, "kind": k, "events": [{"kind": e[0], "depth": e[1], "pc": e[2], "text": e[3]} for e in st.events if e[0] not in ("call", "ret")]}
        for st, k, t in m.ends
    ], "functions": {f"{fn:#x}": m.fn_name(fn) for fn in sorted(m.fn_facts)}}
    if a.creation:
        imm_names: dict[int, str] = {}
        if a.imm_refs:
            for ast, refs in json.loads(Path(a.imm_refs).read_text()).items():
                for r in refs:
                    imm_names[r["start"]] = f"ast {ast}"
        deploy = [st for st, k, _t in m.ends if k == "RETURN"]
        if not deploy:
            print("no deploy path (every path reverts or is cut): no param_map", file=sys.stderr)
        else:
            pm = param_map(m, deploy[0], imm_names)
            out.update(pm)
            print("\nconstructor param map (deploy path):")
            for k, v in pm["param_map"].items():
                where = [f"slot {s}" for s in v["slots"]] + [f"immutable @runtime+{o:#x}" for o in v["immutables"]]
                print(f"  {k:6s} -> {', '.join(where) or '(not stored)'}")
            for s in pm["sstores"]:
                print(f"  {s['pc']:04x} SSTORE S[{s['slot']}] = {s['value']}")
            for im in pm["immutables"]:
                print(f"  immutable runtime+{im['runtime_offset']:#x} = {im['value']}" + (f" ({im['ast_id']})" if im["ast_id"] else ""))
    if a.json:
        K.jdump(out, a.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
