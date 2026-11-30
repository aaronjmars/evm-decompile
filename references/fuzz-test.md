# Differential fuzz test design

`scripts/gen_fuzz_test.py` writes a Foundry test (`Equiv.t.sol`) that proves the rebuilt contract behaves like the real one.
It is evidence beyond the bytecode match: it exercises the constructor path, storage, return data and logs.

## Three contracts, two pairs

- A = our compiled creation code (plus `--ctor-args`), deployed fresh.
- B = the real on-chain creation tx input, deployed fresh. Same constructor state as the real contract.
- C = the real runtime bytecode `vm.etch`ed at `--etch-address`, with B's storage slots 0..N-1 copied in.
  Use the REAL contract address here when the code has address-dependent immutables or hashes (`address(this)` baked in); the default `0xC0FFEE` is only for contracts that do not care.
  For each `--map-slots` slot, C also gets B's entries keyed by B itself (`balanceOf[address(this)]`) and by the deployer (the test
  contract, what an ERC20 constructor mints to), re-keyed for C. Addresses are written EIP-55 checksummed (solc rejects lowercase literals).

Every call is made on both members of a pair: (A, B) and (A, C). Success flag, return data, storage slots 0..N-1 (`--slots`, default 8),
mapping entries for pool addresses at `--map-slots`, and emitted logs (an address equal to the callee is normalised) must agree.
A storage word or mapping value whose low 160 bits equal the callee's own address (`delegates[x]` after `delegate(SELF)`, a packed
address + bool slot) is compared as "self", since each instance has its own address.
Two byte-level tests also run: A's deployed runtime equals B's and C's except the CBOR tail and immutable ranges (`--imm-refs`).

## Test functions

- `testFuzz_randomCalldata`: arbitrary calldata, random msg.value (a quarter of calls send 1 wei), random caller.
- `testFuzz_knownSelectors`: a selector read from the runtime dispatcher plus 0 to 2 random words, plus two negatives (`0xdeadbeef`, `0x00000000`).
- `testFuzz_sequenceVsDeployed` and `testFuzz_sequenceVsEtched`: three-call sequences (state change, state change, read), one fresh pair per test.
- `testFuzz_structuredVsDeployed` and `testFuzz_structuredVsEtched`, only with `--ops`: four-call sequences with well-formed ABI args (address, address[], uint256, bool, bytes32) drawn from the pool, from random callers.
- `test_runtimeCodeEqualsDeployed` and `test_runtimeCodeEqualsEtched`: the byte checks.

## Options (all optional except the three code inputs and `--out`)

| Option | Use |
|---|---|
| `--compiled-creation` | creation code of the rebuilt build, no ctor args (`best.creation.hex` of the matching grid cell) |
| `--onchain-creation` | the real creation tx input, ctor args included (`chain/creation_tx_input.hex`) |
| `--runtime` | the real runtime (`chain/runtime.hex`) |
| `--ctor-args HEX` | appended to the compiled creation (from `fetch_chain.py`, `chain/ctor_args.hex`) |
| `--etch-address 0x..` | where C lives; the real address for address-dependent code |
| `--callers 0xOWNER,..` | msg.sender candidates besides the test contract; give the owner or any role holder, or access-controlled paths never run |
| `--pool 0xA,0xB,..` | addresses used as typed args (plus 0, the callee itself, and two fuzzed addresses) |
| `--ops 'SEL:type,type;SEL:type'` | enables the structured tests; types address, address[], uint256, bool, bytes32 |
| `--map-slots 0,3` | mapping base slots whose entries for the pool addresses are compared |
| `--imm-refs refs.json` | `best.immutables.json`, byte ranges ignored in the code comparison |
| `--selectors 0x..,..` | override the dispatcher read |
| `--pre-etch 0xTOKEN:mock.hex` | etch this runtime at that address before A and B deploy (repeatable): a mock token at the real token address when the constructor checks `extcodesize` or calls it |
| `--real-address 0xREAL` | compare-at-real-address mode (below) |

## Compare-at-real-address mode (`--real-address`)

For code that hashes `address(this)` (batch ids, permits, EIP-712 domains) or bakes it into immutables. In the default mode A and B
get fresh `create` addresses, so those values differ between instances and the pair tests fail on identical code (seen on the kit
fixture: 3 of 6 tests failed on two builds of the same source).

With `--real-address`, A and B are each deployed AT the real address, one at a time: the creation code (A with `--ctor-args`, B the
on-chain tx input) is etched there and called, so the constructor runs with `address(this) == REAL` and `msg.sender` == the test, then
the returned runtime is etched in its place. The same calls run on each side inside its own snapshot, and success flag, return data,
logs and storage (slots 0..N-1, `--map-slots` entries for the pool, callers, the test and REAL) are compared raw: no address
normalisation is needed. `--pre-etch` mocks are etched first, so a constructor that checks the token's code size works.

Tests: `test_realAddrRuntimeCode` (both runtimes as deployed there, immutables included, CBOR tail skipped),
`testFuzz_realAddrRandomCalldata`, `testFuzz_realAddrKnownSelectors`, `testFuzz_realAddrSequence` (3 calls) and, with `--ops`,
`testFuzz_realAddrStructured` (4 typed calls). On the fixture: 5/5 pass at 10000 runs on two builds of the same code, and a build with
`nonce += 2` fails 3 of 5. Limit: during that constructor `extcodesize(address(this))` is the init code length, not 0 (only matters if
the constructor checks its own code size).

Run it in a project with forge-std: `forge install foundry-rs/forge-std --no-git` (or `git clone --depth 1`), then
`forge test --fuzz-runs 10000 -vv` (the runs used: 10000 per test for small contracts, 30000 plus a second seed for e5). Keep the log as `out/fuzz.log`.
The test compiles with the project's settings; it is written to stay shallow enough for an optimizer-off legacy build.

## The three bugs found in e5 (all fixed in the generator, none were contract differences)

1. Calldata patched in place: the helper that swaps an instance address for the callee rewrote the caller's buffer, so the second member of
   the pair saw different calldata. Fix: `_patch` copies the bytes first.
2. Stale state across pairs: a state-changing call on the first pair left state that the second pair then saw. Fix: `vm.snapshotState()`
   before the first pair and `vm.revertToState()` before the second, and a fresh pair per sequence test.
3. The fuzzer fed an instance address (A, B or C) as an argument; each instance saw a different address and logs or mappings diverged.
   Fix: treat every instance address (placeholder `SELF`, a, b, c) as "self" in calldata, log topics and mapping keys.
Also fixed during this build: a stack-too-deep compile error in the storage and mapping check when the project has the optimizer off
(the check is now split into `_sameState` and `_sameMapping`).

## When a test fails

First suspect the test, not the contract: print the failing call with `-vvvv`, check whether the diff is only an address, a snapshot issue or a
role the test never held. A real difference points back to the diff loop (opdiff on the function the failing selector enters).
