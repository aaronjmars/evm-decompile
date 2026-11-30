---
name: evm-decompile
description: "Rebuilds Solidity source for an unverified contract on any EVM chain (address + RPC) that compiles to the same bytecode except the CBOR metadata hash, proves it with a live compare and differential fuzz test, and verifies on Sourcify only on the user's go. Use to decompile or verify a contract, match bytecode, recover source."
---

## What it does

Takes an unverified contract on any EVM chain (an address plus an RPC URL for that chain), fetches its code, and rebuilds a `Contract.sol` that compiles to the same runtime and creation bytecode.
It proves the match three ways: a byte compare of the live code against the Foundry build (`verify_local.py`), a grid over solc settings, and a differential fuzz test against the real contract.
Then, only after the user says go, it submits to Sourcify.

The honest limit, always say it in the report:

- The source is bytecode-equal, not the author's source. Variable and internal names, comments and layout are unknowable.
- Function and custom-error names found by brute force are 32-bit collisions: they hash to the same selector and compile to identical bytes, but they are almost never the author's names. Event names are different: a 256-bit topic match proves the name. A name found in a signature database is real unless someone already verified a collision (seen on e1).
- The CBOR metadata hash never matches (it hashes the exact original source text, license line, pragma and comments). So the goal is a Sourcify partial match: identical bytecode except the metadata.
- An event or custom-error name that no database knows can block a full match (its full 32-byte hash must be found exactly). Stop with a partial result and name the blocker. Proxies are untested. Chains with their own compiler and bytecode format (zkSync Era, Starknet) are out of scope; every chain that runs standard solc output works.

## Flow

`K` below = the `scripts/` folder next to this SKILL.md, wherever your agent installed it (`~/.claude/skills/evm-decompile/scripts`, `~/.agents/skills/evm-decompile/scripts`, `~/.codex/skills/...`, or `./scripts` inside a clone). Run Python with `-I`. Work in a real directory such as `./work/<tag>`, not a temp dir that can be wiped. The RPC URL comes from `$RPC_URL`; the chain is whatever that RPC serves. Heavy steps (grid, name brute force, fuzz) can run on this machine or on any Linux x86-64 box: a cloud VM, a container, a server over SSH. Details and exact commands: [references/vm-runbook.md](references/vm-runbook.md).

1. Fetch locally. `fetch_chain.py --address 0x.. --out <T>/chain --rpc "$RPC_URL"` (the chain comes from the RPC; add `--chain <name or id>` to double-check it) writes runtime, creation tx input, creation without ctor args, ctor args and `meta.json`. Then `fingerprint.py --runtime .. --creation ..` for solc version, selectors, EVM hints, storage hints. The RPC key stays on your machine, never in the VM.
2. Work box. Pick one: this machine (needs a local solc of the exact version and Foundry), or a throwaway Linux x86-64 VM or container (any provider, Docker, SSH). For a VM: upload `scripts/` and `chain/` as one tarball, run `vm_setup.sh <solc version>` (exact solc by checksum, Foundry from the release tarball, builds `selector_brute`). The kit ships `vm.py`, a guarded wrapper for E2B (what this skill was built and tested on); any other provider works the same way with its own create/upload/exec/delete commands. Only touch the VM you created; delete it at the end and confirm it is gone.
3. Draft `Contract.sol` (`contract Target`, MIT, exact pragma of the CBOR solc version) from the fingerprint: storage layout, getters and setters, constants, constructor. Look up names with `cast 4byte` / `cast 4byte-event`; use placeholders for the rest, declared in the target's body order.
4. Grid. `grid_compile.py` over optimizer, runs, viaIR and EVM version (60 cells). One out dir per round (`r1`, `r2`, ...). Notes: [references/settings-grid.md](references/settings-grid.md).
5. Diff loop, at most 30 rounds. Change one thing, then `try.sh` or `grid_compile.py`, then `opdiff.py` for the first hunk (`compare.py` for the first byte). `variants.py` tries several edits at once (`--creation creation.noargs.hex` scores the constructor instead). `disasm.py CODE --around 0x..` reads a range (`disasm.py out/rN` dumps the whole candidate to `.asm`). `symstack.py CODE --sig 'f(uint256)'` reads one function with a named value in every stack slot (paths, SSTOREs, logs, calls; side-effect-free helpers folded into one call line); `--entry 0x..` starts at any helper. When only selectors differ, find names: `selector_search.py` (dictionary), `selector_brute_simd` / `selector_words_simd` (built by `vm_setup.sh` on AVX2/AVX-512, else `selector_brute`; one selector per process), `event_search.py` (topics; `--triples-top`, and `event_brute` over pieces from `event_words.py` for names in no list). `fingerprint.json` lists error ids and call selectors under `other_selector_constants`, shifted `PUSH4 v PUSH1 n SHL` forms already undone. Playbook: [references/matching-playbook.md](references/matching-playbook.md). Log each round (change, match percent) for `result.json`. Plateau stop: if the best match percent has not gone up in 6 rounds (or the run passed ~120 tool calls), stop, write `result.json` as partial with the best cell, the remaining hunks and the blocker, and report; do not keep trying. Batch compile and diff in one call (`try.sh`, or one exec that runs the compile then `opdiff.py`).
6. Match = runtime AND creation equal after the metadata strip. Then fuzz: `gen_fuzz_test.py` (give it the owner as `--callers`, `--real-address 0x..` when the code hashes `address(this)` or bakes it into immutables, `--pre-etch` for a mock token the constructor needs, `--ops` for typed args), `forge test --fuzz-runs 10000`. Design and options: [references/fuzz-test.md](references/fuzz-test.md).
7. Write the `forge/` project (`foundry.toml` with the matching settings and explicit `evm_version`, `src/Contract.sol`, optional `test/Equiv.t.sol`). `forge build --skip test` must reproduce the bytes.
8. Prove it locally, no sandbox (run `scripts/doctor.py` first if the setup is new): `python3 -I $K/verify_local.py <T>/forge auto <address> "$RPC_URL" --creation-input <T>/chain/creation_tx_input.hex`. It builds, fetches the live runtime, strips metadata, masks immutables and prints PARTIAL (expected) or NO MATCH. Exit 0 is required. Write `result.json`, then delete the VM if you used one.
9. Stop and report. Submitting to Sourcify is public and permanent (the source and the collision names become visible, and signature databases learn them). Ask first, submit only on the user's go:
   `forge verify-contract --root <T>/forge <addr> src/Contract.sol:Target --chain <id> --verifier sourcify [--constructor-args 0x..] --watch`
   (`verify_local.py` prints this line with the ctor args filled in). Then confirm: `curl -s https://sourcify.dev/server/v2/contract/<chain>/<addr> | jq '{match,creationMatch,runtimeMatch}'`. Expect `"match"` (partial). `"exact_match"` would mean the metadata matched too, which is not expected. If Sourcify does not support the chain (check `curl -s https://sourcify.dev/server/chains`), say so; the `forge/` project also works with the chain's own explorer (`forge verify-contract --verifier etherscan|blockscout ...`), but only when the user asks for it. Never submit to any other explorer unless asked.

## Output per target dir

```
<T>/
  chain/            runtime.hex, creation_tx_input.hex, creation.noargs.hex, ctor_args.hex, meta.json
  fingerprint.json
  Contract.sol      final source (contract Target)
  settings.json     solc long version, optimizer, runs (and the identical range), viaIR, evmVersion, ctor args, notes
  result.json       status, level, target, rounds[{n, change, match_pct, note}], runtime_match, creation_match,
                    names_real_or_bruteforced, fuzz_result, time_min, cost, sandboxes_removed, blockers
  grid.json         final grid (out/rN/ for the per-round grids and best.* files)
  out/              fuzz.log, brute logs
  forge/            foundry.toml, src/Contract.sol, test/Equiv.t.sol
```

## Gotchas

- Metadata hash never matches; license, pragma and comment lines are guesses that only change it.
- Prefer `selector_brute_simd` (same flags, about 4.8x faster on an AVX-512 box); `vm_setup.sh` builds it when the CPU has AVX2 or AVX-512.
- `selector_brute` now exits when every target has a hit (`-a` to keep going); older copies ran to the end of the max length. Check for leftover processes and kill by exact PID. Search the last missing selector alone (each distinct signature tail costs one keccak per candidate), one process per selector, never a duplicate launch (halves speed). About 3M hashes per second per 2 vCPU core; lowercase up to 7 chars is about 25 minutes. Natural names hit within minutes at `-M 6`.
- Run long VM jobs with `nohup` and poll with short exec calls. A long silent exec stream is cut by the MCP idle timeout (e3 lost time). `selector_search.py` with a 235k word list and 4 targets is too slow in the foreground.
- Forge artifacts zero the immutable ranges. Mask `immutableReferences` ranges on both sides when comparing, and pass `--target-imm` to `opdiff.py` while the layout is shifted.
- A range of optimizer runs gives identical bytes (e5: 1 to 13). Pick the lowest, or 200 if inside. evm default, shanghai, cancun and prague gave identical bytes everywhere; paris fails when PUSH0 is present. Always write `evm_version` explicitly in `foundry.toml`.
- Foundry via `curl | bash` is blocked by auto mode: use the release tarball and check its sha256 (`vm_setup.sh` does).
- Runtime matches but creation does not: the constructor. Write an explicit `constructor` instead of inline initialisers (CALLVALUE check and SSTORE order). Body order follows the jump destinations; a `pure` literal getter differs from `constant`.
- Three fuzz test bugs, fixed in the generator (not contract differences): in-place calldata patching, stale state across the two pairs, the fuzzer feeding an instance address as an argument. Also the stack-too-deep in the storage check with optimizer off, fixed.
- Code that reads `address(this)` into immutables or hashes: use `gen_fuzz_test.py --real-address` (both builds deployed at the real address in turn, compared raw).
- A lone BLOBHASH or MCOPY in the fingerprint hints can be data bytes read as opcodes; the grid decides.
- Keys never go into the sandbox or a file. Keep them in env vars. `fetch_chain.py` and `verify_local.py` never print the RPC URL.
- Never touch sandboxes you did not create (`vm.py` refuses them). `vm.py rm <your name>` then `ls` to prove it is gone. Record the cost.
- With the optimizer on, solc can append a 32-byte constant AFTER the runtime in the creation code and CODECOPY it (m3: the event topic). `fetch_chain.py` takes the boundary from the init code's `PUSH2 <size> CODESIZE SUB` (it prints a note when data follows the runtime; `--creation-len N` overrides), `grid_compile.py` and `variants.py --creation` mask the CBOR block wherever it sits, and `verify_local.py` cuts at the length of the built creation code.
- `fetch_chain.py` finds the creation tx by binary search (archive node) and `trace_block` for factory deploys. If the RPC cannot, pass `--creation-tx 0x..`.
- Deployed library (runtime starts `0x73 <own address> ADDRESS EQ`, creation has no ctor args): the compiled code has 20 zero bytes there, `mask_library_self` (compare.py, opdiff.py) and `split_creation` handle it. Linked libraries it delegatecalls: declare stub `library` blocks and pass `--libraries '{"LibA":"0x.."}'` to `grid_compile.py` (`LIBS=` / `BASE=` for `try.sh`), and `libraries = [...]` in `foundry.toml`. Library external function selectors hash type NAMES (`f(Market storage,Outer,uint256)`), so pick the type names once, then brute-force only the function names; give targets with the same tail to one `selector_brute` run. The sandbox ran only ~1.7M hashes/s per core: an Apple Silicon laptop does ~6M/s (`cc -O3 -mcpu=native`).
- Constructor with several address params (h1): the order cannot be read from the ctor arg values when two are equal. `symstack.py creation.noargs.hex --creation --ctor-args chain/ctor_args.hex [--imm-refs best.immutables.json]` traces the init code symbolically and prints the param map (`arg1 -> slot 0`, `arg2 -> immutable @runtime+0xa4`), whatever the arg values. A typed param (`IERC20 usdc_`) gets its decode inlined while plain `address` params share one helper, which is a visible hint. `variants.py` ranks by `first_op` (index of the first differing op), better than global similarity on big contracts; `variants.py --creation` is the same scorer over the creation code.
- Fuzz test for contracts that call a token in the constructor or batch paths: `--pre-etch 0xTOKEN:mock.hex` plus `--real-address` (the contract hashes `address(this)`).
- Enum validators (l2): the ABI encoder's `lt(v, N)` panic check is normally inlined. If it stays a separate `PUSH1 N DUP2 LT .. JUMP` function for one enum while the others are inlined, the source has a second enum with the same member count (the two validators merge, so the merged one has 2 callers and is not inlined). A dummy same-size enum used in one error fixes it; the error selector does not change (enums hash as uint8).
- A DUPn that differs by one between candidate and target at a call-argument site (l2: `efazedg(.., r1)` not `r2`) is usually a different local with an equal value, not an extra stack slot: count the stack from the earlier call sites before adding locals. `abi.encodeCall(I.f, args)` ORs the selector in after the encoding (`PUSH4 s>>k PUSH1 0xe(0+k) SHL OR`), `abi.encodeWithSelector` stores it first; those shifted constants show up as selector hunks until the real name is in.
- When rewriting the draft with `sd`, use `sd -F` for text with parentheses: without `-F` the pattern is a regex and silently changes nothing.
- The solc that `vm_setup.sh` fetches is the Linux amd64 build: it runs only in the sandbox. On macOS use a macOS solc of the same version (or compile in the sandbox).
- Imports: `grid_compile.py` and `variants.py` use the source's directory as `--base-path` when the source has `import` lines, so vendored OpenZeppelin files next to it resolve without flattening; `--remappings '@openzeppelin/=oz/'` for package-style paths. `grid_compile.py --details '{"yul":false}'` tries optimizer details.
- Event topic in no word list, brute space or word pair (m4): build pieces from real code, `event_words.py --sol <dirs> [--4byte-pages 50] --pieces-out pieces.txt`, then `event_brute -w pieces.txt -t 0xTOPIC:'(shape)' -k 3 -n 1000 -L 40` (built by `vm_setup.sh`; macOS: `cc -O3 -mcpu=native`). Full 32-byte compare, so a hit is the real name: `ReserveDataUpdated(address,uint256x5)`, in no harvested file, hit in 33 s from 1984 pieces of a local corpus where the pair search missed. Still blocked: set `status: "blocked"` in `result.json` and list each one in `blockers` (`event_search.py --report F` writes `{"kind": "event_name", "topic": "0x..", "tried": [..], "hashes": N}`; add the event_brute `-k/-n/-L` you ran), with the best match percent. Never invent an event name: a wrong topic changes the bytes.

## Sub-agent brief template (one target)

For agents that can hand work to a helper agent (Claude Code subagents, Codex, others). Agents without helpers follow the same rules themselves.

> Goal: rebuild Solidity for the unverified contract `<address>` on chain `<id>` so it compiles byte-identical except the CBOR metadata hash. Use the `evm-decompile` skill (read SKILL.md and the references it names). Work dir `./work/<tag>`.
> Rules: fetch chain data locally with `$RPC_URL`; keys never in the VM or a file. At most one VM `decomp-<tag>` (E2B via `vm.py`, or any Linux box you were given); delete it at the end and show it is gone; never touch other VMs. At most 30 diff rounds; stop and report the best cell and the remaining hunks if the match has not moved for 6 rounds. Do NOT submit to Sourcify or any explorer.
> Done when: runtime and creation both equal after the metadata strip, the fuzz test passes, `forge build --skip test` reproduces the bytes, and `verify_local.py` exits 0. Write `result.json` and the layout from SKILL.md.
> Say plainly which names are real and which are brute-forced collisions.
> Final report under ~1,500 chars; full detail in `result.json` (path in the report), never a REPORT or summary .md. Never background a job and end your turn waiting for it. Poll long sandbox jobs with short exec calls.
> Long sandbox jobs: start them detached inside the sandbox (`nohup ... > ~/w/job.log 2>&1 &`) and check `tail ~/w/job.log` with a short exec now and then; never sit in a long foreground `sleep`. Locally, run it in the background and check its log.
