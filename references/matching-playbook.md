# Matching playbook: draft, diff loop, names

What worked in practice. The loop is: change one thing, compile, look at the first diff, repeat. Max 30 rounds.

## 1. Read the fingerprint before writing any Solidity

`fingerprint.py` gives selectors with their jump destinations, the dispatcher style, EVM hints, metadata (solc version) and the creation
split. Install `evmole` (`pip install evmole`) in the sandbox for argument types, mutability and storage slots; the script uses it when present.

- Jump destinations tell the order the function bodies sit in the code. Declare the functions in that order (e1 round 2, e5 round 2: placeholder
  names "in the target selector order"). The dispatcher itself is always sorted by selector value, so placeholder names must also give selectors
  that sort into the same positions; otherwise the dispatcher differs until the real names are found (e3: a placeholder setter named so its selector sorts first).
- Storage: packed offsets come from the SLOAD/SSTORE masks (`bool` at slot 0 byte 0, `uint32` at offset 1, and so on). Declare the variables in slot order.
- Constants: a getter that only returns a literal is either `constant` or a `pure` function returning the literal. They compile differently
  (e1: an explicit `pure` function returning `0x07f6be32` gave the `PUSH0 PUSH4 SWAP1 POP SWAP1 JUMP` shape).
- Initial values: inline initialisers versus an explicit `constructor` give different creation code (a CALLVALUE check and the order of SSTOREs).
  When the runtime matches but the creation code is a few percent off, write the explicit constructor and assign in the order of the SSTOREs (e1 round 4, e4 round 3).
- String state vars (`name`, `symbol`) set in the constructor: if the creation code starts `PUSH1 0x80 ... CALLVALUE` before the strings are written, assign them in the constructor body (m2). Inline `string public name = ".."` allocates them first (`PUSH1 0xc0`) and puts the CALLVALUE check after.
- Counter bumps: `x++` and `x += 1` compile differently (increment helper vs checked-add helper); try both when one hunk is in a counter (m2).
- Event topics (`PUSH32`) and custom error selectors (`PUSH4`) are the other literals to collect; `fingerprint.py` lists them (`push32_constants`, `other_selector_constants`).
  Solc often emits a selector as `PUSH4 v PUSH1 n SHL` with n above 0xe0: the real selector is `(v << (n - 0xe0)) & 0xffffffff`
  (0x1f059cfd SHL 0xe3 = 0xf82ce7e8). The fingerprint already undoes it; brute-forcing the raw `v` targets the wrong hash.

## 2. Look names up, then search

Public lookups first: `cast 4byte 0x<selector>`, `cast 4byte-event 0x<topic0>`, `cast sig 'name(types)'` to test a guess (e4: `getGrape()` guessed from the pattern,
checked with `cast sig`). Caveat seen on e1: after the Sourcify submit, `cast 4byte` returns the brute-forced name (`adunwds()`), so a signature
database hit is not proof the author chose that name, especially for a contract someone already verified.

Search order for a selector that no database knows:

1. `selector_search.py` with `words_solidity.txt` and, if the contract looks natural-language, a bigger word list (`--bg`-style: a 235k-word list with 4 targets is too slow in the foreground).
2. `selector_brute.c`, one selector per process. The signature tail must be exact (`'()'`, `'(bool)'`, `'(address,uint256)'`), take argument types from evmole or the ABI decoder in the code.
   - Lowercase `-c abcdefghijklmnopqrstuvwxyz` up to `-M 7`: about 8e9 candidates, roughly 25 minutes per selector on one 2 vCPU cloud core (about 3M hashes per second). e2 found both names this way.
   - camelCase after a prefix: `-p set -f ABCDEFGHIJKLMNOPQRSTUVWXYZ -c abcdefghijklmnopqrstuvwxyz`. Natural names (e4: `capricorn`, `getCapricorn`, `setDriver`) hit within minutes at `-M 6` (len up to 5 took under 2 minutes for 4 targets).
   - Mixed alphanumerics for random-looking names (e5: `v3UrG8`, `bD8u9t`): `-c` with letters and digits; 62^6 is about 5.7e10, so shard with `-s I/N` over several cores.
   - Expected cost for any selector is about 2^32 = 4.3e9 hashes whatever the charset. A hit is a 32-bit collision: the name compiles to identical bytes but is almost never the author's. Prefer the most natural name among several hits (e3 listed 3 alternatives for one selector).
   - `selector_brute` now exits when every target has a hit (`-a` keeps going). Earlier runs kept running to the end of the max length: always check for a leftover process and stop it by exact PID.
   - Searching several targets together costs one keccak per distinct suffix per candidate. Search the last missing selector alone (3x faster in e3), and never launch the same job twice (it halves the speed).
   - Faster: `selector_brute_simd.c` is a drop-in (same flags) with SIMD keccak, 4.8x faster on an AVX-512 box (12.7M hashes/s vs 2.6M; build line in its header, `-DLANES=8`). Two shards on the 2 vCPUs share one core, so total speed does not double. `selector_words_simd.c -w words.txt` tries single words and word pairs (Pascal, camel, Cap+lower), about 9M hashes/s. m4 (16 selectors) took about 2 hours with it.
   - Event topics can go through the same tools: pass the first 4 bytes of the topic as the target with `-a` (the first hit is usually a 32-bit false positive), then confirm the full 32-byte topic with `cast keccak` before believing it (m4 had 20+ false candidates).
   - `vm_setup.sh` builds `selector_brute_simd` and `selector_words_simd` when the CPU has AVX2 or AVX-512: use them first.
   - Start it with `nohup` in the sandbox and poll with short exec calls. A long silent exec stream is cut by the MCP idle timeout (e3 lost time to this).
3. Events: `event_search.py` hashes the full 32-byte topic0, so a hit IS proof of the name (e5: `Cast` and `Girt` are real). The shape is the argument tuple without names or `indexed`.
   A name in no word list (m4) is still, almost always, a few common code words glued together. Build pieces from real code:
   `event_words.py --sol <repos> --sol lib/ [--4byte-pages 50] --names-out names.txt --pieces-out pieces.txt` (event, function,
   error, struct and variable names split at camelCase, most frequent first; 4byte has ~279k public event signatures). Try `names.txt` as
   `--words` first, then `event_brute -w pieces.txt -t 0xTOPIC:'(shape)' -k 3 -n 1000 -L 40` (one keccak per candidate per shape, 1e9 for
   k=3 n=1000, minutes on a laptop; `-s I/N` shards, `-p Prefix` fixes a start). Small spaces: `event_search.py --triples-top 150`.
   `--report F` on event_search writes what was tried for the `blockers` entry when nothing hits.
4. Custom errors: the selector is 4 bytes, so an error name is another collision (e5: `bjBYQy`). Use `opdiff.py --keep-push4` to see the error selector the code really pushes.

## 3. The diff loop

1. `grid_compile.py` (or `try.sh` once the cell is known) on the current source. Record round number, change and match percent in `result.json`.
2. `opdiff.py --target runtime.hex --candidate best.runtime.hex --immutables best.immutables.json [--target-imm ...]`. It masks PUSH2 jump targets and PUSH4 operands, so
   the hunks show WHICH statement is wrong rather than every shifted jump. Zero hunks means identical modulo targets and selectors; the last line says whether the real bytes match.
   Add `--keep-push4` to see selector and error-id differences.
3. `compare.py` gives the first diverging byte with opcode context and the enclosing function hint (dispatcher, a selector's ABI-decode stub, or the likely body: the dispatcher dests are only the stubs, the bodies sit after them). `disasm.py best.runtime.hex --around 0x3c2` prints the ops around any byte; `disasm.py out/rN` dumps the whole candidate to `best.runtime.asm` and `best.creation.asm`.
   To read what a block does, `symstack.py best.runtime.hex --sig 'f(uint256)'` (or `--entry 0x..` for a helper; missing slots become `in0, in1`) follows every path with
   a named value per stack slot: `SSTORE map4[caller] = add(map4[caller], arg0)`, `LOG3 topics=[..]`, `STATICCALL S[1] 0x70a08231(this)`. Helpers without side effects are
   folded into `checked_math@0x42b(arg0, map4[0]) = ..`, so a big library reads like calls; `--trace` prints every op with the top stack slots, `--json` the paths.
   Constructor: `symstack.py creation.noargs.hex --creation --ctor-args ctor_args.hex` gives the param map (param -> slot / immutable offset) even when values are equal.
4. `variants.py --variants variants.json` compiles many small source edits at one setting and ranks them, so a hunk with several plausible rewrites is settled in one call
   (`[["old","new"], ["old2","new2","all"]]` per variant, each old text must match once unless `all`). Rows rank by the index of the first
   differing op (better than global similarity on big contracts). Once the runtime matches, `--creation chain/creation.noargs.hex` scores the
   constructor the same way (init order, `10 ** decimals_` vs `10 ** uint256(decimals_)`, ctor param decoding).
5. Fix the biggest hunk first, repeat. Typical moves seen in e5 (via-IR, 10 rounds, 33 to 100 percent): optimizer runs 200 to 1; `unchecked` loop counters;
   `n += 1` instead of `++n`; operand order `1 | (id << 12)`; defining external functions before internals (jumped 69.5 to 95.9); renaming an event (the topic literal matched);
   then names. If two candidate rewrites compile to the same bytes, either is fine.
6. Stop at 30 rounds or when the similarity has not moved for 6 rounds: report the best cell and the remaining hunks instead of pushing on.

## 4. After runtime and creation match

Fuzz (references/fuzz-test.md), write the `forge/` project, run `verify_local.py`. The Sourcify submit waits for the user's go.

## Names in the source

Contract is always `Target` in `Contract.sol`. Internals, variables and modifiers that have no selector or topic are placeholders ("unknowable"): say so in `result.json`.
Record for each name whether it is real (database or 256-bit event proof) or a brute-forced collision.

- An internal helper that is inlined at most call sites but stays out of line at one (legacy optimizer): give that one site its own small no-argument helper (h2: a dedicated `_guardReady()` closed the last 2 hunks). The inliner decides per helper, so splitting the call site changes what stays a separate function.
- Stuck on one block where the compiler orders stack loads differently (legacy codegen, optimizer on): its common-subexpression pass only rewrites a block when the result has strictly fewer ops. Lengthen your raw block with a scoped dummy local, e.g. `{ uint256 y = x; }` between the two statements, so the pass kicks in and emits the target order (helper library B, 0x828ab6a6, closed this way after 28 failed variants). Bare `x;` emits nothing and does not help.
