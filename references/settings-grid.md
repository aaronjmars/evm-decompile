# Settings grid notes

How to read the grid and pick the settings that go into `foundry.toml`. Tested with solc 0.8.20 to 0.8.37.

## What the grid is

`scripts/grid_compile.py` compiles one source over every cell and scores each against the deployed runtime
(metadata stripped, immutables masked): equal or not, longest common prefix (lcp), byte similarity, and the same for
the creation code when `--creation` is given. Defaults give 60 cells:

- optimizer off (1 cell per evm/viaIR pair, runs is irrelevant) or on x runs 200, 1, 1000, 10000, 999999
- viaIR false, true
- evm default, cancun, prague, shanghai, paris

It writes `OUT/grid.json` (all cells, best first) and, for the best cell, `best.runtime.hex`, `best.creation.hex`,
`best.settings.json`, `best.immutables.json`. Use one OUT dir per round (`r1`, `r2`, ...) so the history is kept.
Exit 0 means some cell matches the runtime exactly. Narrow the grid once the family is known (`--optimizer on --via-ir true --evm shanghai --runs 1`): `try.sh` does that in one line plus an opdiff.

## The solc version comes first

The CBOR trailer at the end of the runtime holds the exact solc version (3 raw bytes) and the metadata hash
(`fingerprint.py` prints both). Use that exact binary: a different patch version changes the bytes. `vm_setup.sh` installs it
by checksum. The metadata hash itself can never be reproduced (see SKILL.md, honest limit).

## Reading a first-draft grid

- A wrong draft still points at the right family. In e1 to e4 the best cell of the very first draft was `opt=off, viaIR=false`
  with an already equal body length, and only selector constants and dispatcher order differed. That means: legacy codegen,
  optimizer off, the shape is right, now find names.
- e5 was different: the first draft scored 33 percent in the via-IR cell at runs=200. Rise came in steps as the source changed
  (runs 1, unchecked counters, operand order, function order). Re-run the grid after each big source change, the best cell can move.
- `fingerprint.py` hints (heuristics, the grid decides): many unoptimised ABI helper patterns means optimizer off legacy; a runtime that does
  not start with `6080604052` (free memory pointer) and checks calldatasize first looked like via-IR in e5.
- Mixed first guess: if the best cells all have similar scores, change the source first, not the settings.

## Equivalence classes (you cannot pin these from bytecode)

- evmVersion: default, shanghai, cancun and prague gave identical bytes for every target (no new opcodes used). Any one of them
  is a valid pick. paris and london fail whenever the code has PUSH0 (solc 0.8.20 and later emit it for the default EVM). Put the
  value in `foundry.toml` explicitly: the runs used cancun (0.8.28, 0.8.33) and shanghai (0.8.20).
- optimizer runs: a whole range gives identical bytes (e5: runs 1 to 13 identical, 14 and up differ). Take the lowest value of the
  range, or 200 if it is inside. Sourcify reads the settings from the metadata we submit, so any in-range value verifies.
- optimizer off still records runs=200 in the metadata (the solc default). Irrelevant to the bytes.
- License, pragma line and comments: guesses. They change only the metadata hash. Use `// SPDX-License-Identifier: MIT` and an
  exact `pragma solidity 0.8.X;` matching the CBOR version.

## foundry.toml shapes that reproduced the bytes

Legacy, optimizer off (e1 to e4):

```toml
[profile.default]
src = "src"
out = "out"
solc = "0.8.33"
optimizer = false
via_ir = false
evm_version = "cancun"
auto_detect_solc = false
bytecode_hash = "ipfs"
cbor_metadata = true
```

Optimizer on, via-IR (e5):

```toml
[profile.default]
src = "src"
solc = "0.8.20"
auto_detect_solc = false
optimizer = true
optimizer_runs = 1
via_ir = true
evm_version = "shanghai"
bytecode_hash = "ipfs"
```

Build with `forge build --skip test` (the test dir needs forge-std). In the sandbox, pin the solc binary with `--use /home/user/w/solc`
(or `solc = "/home/user/w/solc"` in a throwaway copy of the toml) so forge does not download one; the toml that ships keeps the version string.

## Immutables

solc leaves immutable slots as zero bytes in the compiled runtime and the artifact's `immutableReferences` lists them
(`{astId: [{start, length}]}`). The deployed code has the real values there. Forge artifacts zero these ranges too, so mask the same
ranges on BOTH sides before comparing (`compare.py --immutables`, `verify_local.py` does it). In the creation code the ranges sit at the
runtime offset inside the creation bytes (`grid_compile` handles it with `base`).
To align an opdiff when the compiled layout is still shifted, pass the deployed immutable values with `--target-imm V1,V2,..`
(zeroed by value on the target side). Constructor args (initcode tail) are not part of the creation code compare: split them with
`fetch_chain.py` / `fingerprint.py --creation` and pass them to the fuzz test (`--ctor-args`) and to `forge verify-contract`.
