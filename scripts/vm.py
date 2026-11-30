#!/usr/bin/env python3
"""Create, use and delete E2B sandboxes ("VMs") safely.

Only touches sandboxes this tool created: each one gets metadata
`created-by=claude-e2b-skill` + a random `owner-token`, and id + token are kept
in a local ledger. `rm`, `pause`, `exec`, `put`, `get`, `url` and `extend`
refuse any sandbox that is not in the ledger or whose live token does not
match, so other chats', benches' and apps' sandboxes in the team are never hit.

Usage:
  vm.py create [--name N] [--template base] [--timeout MIN] [--on-timeout kill|pause] [--no-internet] [--env K=V]
  vm.py ls [--all]                       # ledger entries with live state (--all: include killed)
  vm.py exec <id|name> [--cwd D] [--user U] [--bg] [--timeout S] -- <command...>
  vm.py put <id|name> <local> <remote>   # upload a file
  vm.py get <id|name> <remote> <local>   # download a file
  vm.py url <id|name> <port>             # public https URL for a port
  vm.py extend <id|name> <minutes>       # reset the timeout to N minutes from now
  vm.py pause <id|name> | resume <id|name>
  vm.py rm <id|name>... [--dry-run]       # kill sandboxes this tool created
  vm.py rm --mine [--dry-run]             # kill every live sandbox in the ledger

The API key comes from $E2B_API_KEY (or the `pass` entry api/e2b if set up) and is never printed.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import secrets
import shlex
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

LEDGER = Path(os.environ.get("E2B_VM_LEDGER", "~/.cache/e2b-skill/ledger.jsonl")).expanduser()
OWNER_KEY = "created-by"
OWNER_VALUE = "claude-e2b-skill"
TOKEN_KEY = "owner-token"
PASS_ENTRY = os.environ.get("E2B_PASS_ENTRY", "api/e2b")
_KEY: str | None = None


def api_key() -> str:
    global _KEY
    if _KEY is None:
        if os.environ.get("E2B_API_KEY"):
            _KEY = os.environ["E2B_API_KEY"]
        else:
            try:
                out = subprocess.run(["pass", "show", PASS_ENTRY], capture_output=True, text=True, check=True).stdout
            except (OSError, subprocess.CalledProcessError):
                sys.exit("set E2B_API_KEY (get one at https://e2b.dev/dashboard)")
            _KEY = out.splitlines()[0].strip()
    return _KEY


def read_ledger() -> list[dict]:
    """Append-only event log, merged per box (later lines update earlier ones).

    A box is keyed by its owner token when the event has one (create, pending,
    resolve), else by id (killed events). Pending rows have id None until the
    box is found.
    """
    if not LEDGER.exists():
        return []
    merged: dict[str, dict] = {}
    id_to_key: dict[str, str] = {}
    for line in LEDGER.read_text().splitlines():
        if not line.strip():
            continue
        ev = json.loads(line)
        sid = ev.get("id")
        if ev.get("token"):
            key = "t:" + ev["token"]
            if sid:
                id_to_key[sid] = key
        elif sid:
            key = id_to_key.get(sid, "i:" + sid)
        else:
            continue
        merged.setdefault(key, {}).update(ev)
    rows = [r for r in merged.values() if r.get("token")]
    for r in [r for r in rows if not r.get("id") and not r.get("deleted")]:
        resolve_pending(r)
    return [r for r in rows if r.get("id") or not r.get("deleted")]


def find_by_token(token: str):
    """Id of the live (running or paused) sandbox carrying this owner token, or None."""
    from e2b import Sandbox, SandboxQuery, SandboxState

    q = SandboxQuery(metadata={OWNER_KEY: OWNER_VALUE, TOKEN_KEY: token},
                     state=[SandboxState.RUNNING, SandboxState.PAUSED])
    for info in Sandbox.list(query=q, api_key=api_key()).next_items():
        if (info.metadata or {}).get(TOKEN_KEY) == token:
            return info.sandbox_id
    return None


PENDING_GIVE_UP_S = 3600  # a pending create with no box after this long never made one


def resolve_pending(r: dict) -> None:
    """Fill in the id of a pending row from its owner-token metadata."""
    try:
        sid = find_by_token(r["token"])
    except Exception as e:  # noqa: BLE001 - lookup failure: leave it pending
        print(f"lookup by owner-token failed: {str(e)[:200]}", file=sys.stderr)
        return
    if sid:
        r.update(id=sid, pending=False)
        append_ledger({"id": sid, "name": r.get("name"), "token": r["token"], "pending": False})
        return
    try:
        age = (datetime.now(UTC) - datetime.fromisoformat(r["created"])).total_seconds()
    except (KeyError, ValueError):
        age = 0
    if age > PENDING_GIVE_UP_S:
        r["deleted"] = now()
        append_ledger({"token": r["token"], "deleted": r["deleted"], "note": "pending create never made a box"})


def append_ledger(ev: dict) -> None:
    """Locked single-line append, safe with many parallel callers."""
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    with open(LEDGER, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(json.dumps(ev) + "\n")
        f.flush()
        fcntl.flock(f, fcntl.LOCK_UN)


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def live(sid: str):
    """(state, metadata) of a sandbox; ('gone', None) once it is killed or expired."""
    from e2b import NotFoundException, Sandbox, SandboxNotFoundException

    try:
        info = Sandbox.get_info(sid, api_key=api_key())
    except (SandboxNotFoundException, NotFoundException):
        return "gone", None
    except Exception as e:  # older SDKs raise a generic error with 404 text
        if "404" in str(e) or "not found" in str(e).lower():
            return "gone", None
        raise
    st = getattr(info.state, "value", info.state)
    return str(st), dict(info.metadata or {})


def resolve(target: str) -> dict:
    """Ledger row for an id or name this tool made, or exit 2."""
    hits = [r for r in read_ledger() if not r.get("deleted") and r.get("id") and target in (r["id"], r.get("name"))]
    if not hits:
        print(f"REFUSED {target}: not created by this tool (not in ledger {LEDGER})", file=sys.stderr)
        sys.exit(2)
    if len(hits) > 1:
        print(f"REFUSED {target}: name matches {len(hits)} sandboxes, use the id", file=sys.stderr)
        sys.exit(2)
    return hits[0]


def owned(r: dict) -> str:
    """Check the live token; return live state or exit."""
    st, meta = live(r["id"])
    if st == "gone":
        append_ledger({"id": r["id"], "deleted": now()})
        print(f"{r['id']} {r.get('name')}: gone (killed or timed out), marked deleted", file=sys.stderr)
        sys.exit(1)
    if not meta or meta.get(OWNER_KEY) != OWNER_VALUE or meta.get(TOKEN_KEY) != r["token"]:
        print(f"REFUSED {r['id']}: live owner token does not match ledger", file=sys.stderr)
        sys.exit(2)
    return st


def attach(r: dict, resume: bool = False):
    from e2b import Sandbox

    owned(r)
    # connect() resumes a paused sandbox; only allow that when asked
    st, _ = live(r["id"])
    if st == "paused" and not resume:
        print(f"{r['id']} is paused; run `vm.py resume {r.get('name') or r['id']}` first", file=sys.stderr)
        sys.exit(1)
    return Sandbox.connect(r["id"], api_key=api_key())


def cmd_create(a) -> int:
    from e2b import Sandbox

    token = secrets.token_hex(8)
    meta = {OWNER_KEY: OWNER_VALUE, TOKEN_KEY: token}
    if a.name:
        meta["name"] = a.name
    envs = dict(kv.split("=", 1) for kv in a.env)
    kw = dict(
        template=a.template,
        timeout=a.timeout * 60,
        metadata=meta,
        envs=envs or None,
        api_key=api_key(),
        lifecycle={"on_timeout": a.on_timeout, "auto_resume": False},
    )
    if a.no_internet:
        kw["allow_internet_access"] = False
    # pending row first, so a timeout or crash mid-create never loses the box
    append_ledger({"id": None, "name": a.name, "token": token, "created": now(), "deleted": None, "pending": True})
    try:
        sb = Sandbox.create(**kw)
    except Exception as e:  # noqa: BLE001 - any failure: the box may exist anyway
        print(f"create failed: {type(e).__name__}: {str(e)[:300]}", file=sys.stderr)
        sid = None
        for i in range(6):
            try:
                sid = find_by_token(token)
            except Exception as le:  # noqa: BLE001
                print(f"lookup by owner-token failed: {str(le)[:200]}", file=sys.stderr)
            if sid:
                break
            if i < 5:
                time.sleep(5)
        if not sid:
            print(f"no box found with owner-token {token}; the row stays pending, `vm.py ls`/`rm --mine` re-check it", file=sys.stderr)
            return 1
        append_ledger({"id": sid, "name": a.name, "token": token, "pending": False})
        print(f"box exists anyway, saved to ledger: {sid}", file=sys.stderr)
        print(json.dumps({"id": sid, "name": a.name, "create_error": True}))
        return 1
    append_ledger({"id": sb.sandbox_id, "name": a.name, "token": token, "pending": False})
    print(json.dumps({"id": sb.sandbox_id, "name": a.name, "template": a.template or "base",
                      "timeout_min": a.timeout, "on_timeout": a.on_timeout}))
    return 0


def cmd_ls(a) -> int:
    rows = [r for r in read_ledger() if a.all or not r.get("deleted")]
    if not rows:
        print("no sandboxes created by this tool")
        return 0
    for r in rows:
        if not r.get("id"):
            print(f"{'(no id yet)':<20}  {(r.get('name') or '-'):<24} pending  created {r.get('created')}  token {r['token']}")
            continue
        st = "killed" if r.get("deleted") else live(r["id"])[0]
        if st == "gone":
            append_ledger({"id": r["id"], "deleted": now()})
        print(f"{r['id']}  {(r.get('name') or '-'):<24} {st:<8} created {r['created']}  deleted {r.get('deleted') or '-'}")
    return 0


def cmd_exec(a) -> int:
    from e2b import CommandExitException

    sb = attach(resolve(a.target))
    # one arg = a shell string as given; several = joined with quoting kept
    cmd = a.command[0] if len(a.command) == 1 else shlex.join(a.command)
    if a.bg:
        h = sb.commands.run(cmd, background=True, cwd=a.cwd, user=a.user)
        print(json.dumps({"pid": h.pid, "background": True}))
        return 0
    try:
        res = sb.commands.run(cmd, cwd=a.cwd, user=a.user, timeout=a.timeout,
                              on_stdout=lambda s: print(s, end="" if s.endswith("\n") else "\n", flush=True),
                              on_stderr=lambda s: print(s, end="" if s.endswith("\n") else "\n", file=sys.stderr, flush=True))
        return res.exit_code
    except CommandExitException as e:
        return e.exit_code


def cmd_put(a) -> int:
    sb = attach(resolve(a.target))
    with open(a.local, "rb") as f:
        info = sb.files.write(a.remote, f)
    print(f"uploaded {a.local} -> {getattr(info, 'path', a.remote)}")
    return 0


def cmd_get(a) -> int:
    sb = attach(resolve(a.target))
    data = sb.files.read(a.remote, format="bytes")
    Path(a.local).write_bytes(bytes(data))
    print(f"downloaded {a.remote} -> {a.local} ({len(data)} bytes)")
    return 0


def cmd_url(a) -> int:
    sb = attach(resolve(a.target))
    print(f"https://{sb.get_host(a.port)}")
    print("note: public to anyone with the link while the sandbox runs", file=sys.stderr)
    return 0


def cmd_extend(a) -> int:
    sb = attach(resolve(a.target))
    sb.set_timeout(a.minutes * 60)
    print(f"{sb.sandbox_id}: timeout reset to {a.minutes} min from now")
    return 0


def cmd_pause(a) -> int:
    from e2b import Sandbox

    r = resolve(a.target)
    owned(r)
    Sandbox.pause(r["id"], api_key=api_key())
    print(f"paused {r['id']} (kept until killed: run `vm.py rm` when done)")
    return 0


def cmd_resume(a) -> int:
    sb = attach(resolve(a.target), resume=True)
    if a.minutes:
        sb.set_timeout(a.minutes * 60)
    print(f"resumed {sb.sandbox_id} state {live(sb.sandbox_id)[0]}")
    return 0


def cmd_rm(a) -> int:
    from e2b import Sandbox

    mine = [r for r in read_ledger() if not r.get("deleted")]
    for r in [r for r in mine if not r.get("id")]:
        print(f"pending create {r.get('name')} (token {r['token']}): no box found yet, skipped", file=sys.stderr)
    mine = [r for r in mine if r.get("id")]
    if a.mine:
        targets = mine
    else:
        targets = []
        for t in a.targets:
            hit = [r for r in mine if t in (r["id"], r.get("name"))]
            if not hit:
                print(f"REFUSED {t}: not created by this tool (not in ledger {LEDGER})", file=sys.stderr)
                return 2
            targets.extend(hit)
    if not targets:
        print("nothing to delete")
        return 0
    rc = 0
    for r in targets:
        st, meta = live(r["id"])
        if st == "gone":
            print(f"{r['id']} {r.get('name')}: already gone, marking deleted")
            append_ledger({"id": r["id"], "deleted": now()})
            continue
        if not meta or meta.get(OWNER_KEY) != OWNER_VALUE or meta.get(TOKEN_KEY) != r["token"]:
            print(f"REFUSED {r['id']} {r.get('name')}: live owner token does not match ledger", file=sys.stderr)
            rc = 2
            continue
        if a.dry_run:
            print(f"would kill {r['id']} {r.get('name')} (state {st})")
            continue
        Sandbox.kill(r["id"], api_key=api_key())
        for _ in range(15):  # kill can take a moment to show; poll before calling it unconfirmed
            st, _ = live(r["id"])
            if st == "gone":
                break
            time.sleep(2)
        ok = st == "gone"
        print(f"{'killed' if ok else 'KILL NOT CONFIRMED'} {r['id']} {r.get('name')} (final state {st})")
        if ok:
            append_ledger({"id": r["id"], "deleted": now()})
        else:
            rc = 1
    return rc


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("create")
    c.add_argument("--name")
    c.add_argument("--template", help="template name or id (default: base)")
    c.add_argument("--timeout", type=int, default=30, help="minutes before the sandbox ends (default 30; Pro max 1440)")
    c.add_argument("--on-timeout", choices=["kill", "pause"], default="kill",
                   help="kill (default) or pause; a paused sandbox is kept forever until rm")
    c.add_argument("--no-internet", action="store_true")
    c.add_argument("--env", action="append", default=[], metavar="K=V")
    c.set_defaults(fn=cmd_create)

    l = sub.add_parser("ls")
    l.add_argument("--all", action="store_true")
    l.set_defaults(fn=cmd_ls)

    e = sub.add_parser("exec")
    e.add_argument("target")
    e.add_argument("--cwd")
    e.add_argument("--user")
    e.add_argument("--bg", action="store_true", help="start in background, print pid, return")
    e.add_argument("--timeout", type=float, default=600, help="seconds (default 600, 0 = none)")
    e.set_defaults(fn=cmd_exec)

    for name, fn, extra in (("put", cmd_put, ("local", "remote")), ("get", cmd_get, ("remote", "local"))):
        s = sub.add_parser(name)
        s.add_argument("target")
        for x in extra:
            s.add_argument(x)
        s.set_defaults(fn=fn)

    u = sub.add_parser("url")
    u.add_argument("target")
    u.add_argument("port", type=int)
    u.set_defaults(fn=cmd_url)

    x = sub.add_parser("extend")
    x.add_argument("target")
    x.add_argument("minutes", type=int)
    x.set_defaults(fn=cmd_extend)

    pa = sub.add_parser("pause")
    pa.add_argument("target")
    pa.set_defaults(fn=cmd_pause)

    re_ = sub.add_parser("resume")
    re_.add_argument("target")
    re_.add_argument("--minutes", type=int, default=30, help="new timeout after resume (default 30)")
    re_.set_defaults(fn=cmd_resume)

    r = sub.add_parser("rm")
    r.add_argument("targets", nargs="*")
    r.add_argument("--mine", action="store_true")
    r.add_argument("--dry-run", action="store_true")
    r.set_defaults(fn=cmd_rm)

    argv = sys.argv[1:]
    command: list[str] = []
    if argv[:1] == ["exec"]:
        # everything after the first `--` is the remote command, so exec flags can sit anywhere before it
        if "--" not in argv:
            p.error("exec needs a command after --, e.g. vm.py exec NAME --bg -- 'cmd'")
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    a = p.parse_args(argv)
    if a.cmd == "rm" and not a.mine and not a.targets:
        p.error("rm needs <id-or-name>... or --mine")
    if a.cmd == "exec":
        a.command = command
        if not a.command:
            p.error("exec needs a command after --")
        if a.timeout == 0:
            a.timeout = None
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
