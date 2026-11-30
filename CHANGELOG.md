# Changelog

## 0.1.0 - 2026-11-30

First public release.

- Works in any coding agent: `install.sh` links the skill into Claude Code, Codex, Gemini CLI, Cursor, OpenCode, Copilot, Droid and pi; `AGENTS.md` for agents that open the repo directly; SKILL.md no longer assumes a Claude path.
- Any EVM chain: `fetch_chain.py` and `verify_local.py` take the chain from the RPC (`--chain` / `auto` optional).
- Any work box: this machine or any Linux VM or container; the bundled `vm.py` (E2B) is one option.

- Claude Code skill that rebuilds Solidity for an unverified EVM contract, byte-identical except the metadata hash, and verifies it on Sourcify on the user's go.
- Tools: fetch_chain, fingerprint, grid_compile, compare, opdiff, variants, disasm, symstack, selector and event name search (Python + C, SIMD builds), gen_fuzz_test, verify_local, vm_setup.sh, vm.py (E2B).
- `scripts/doctor.py`: one-command setup check.
- Plateau stop: the diff loop ends after 6 rounds with no progress and reports a partial result.
- CI: kit tests and a forge fuzz test on every push and pull request.
