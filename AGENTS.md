# AGENTS.md

This repo is an agent skill: **evm-decompile** rebuilds Solidity for an unverified contract on any EVM chain so it compiles to the same bytecode, proves it, and verifies it on Sourcify only when the user says go.

Any coding agent (Codex, Claude Code, Gemini CLI, Cursor, OpenCode, Copilot, Aider, ...) can run it from this folder:

1. Read [SKILL.md](SKILL.md) and follow its Flow. `K` = `./scripts` in this repo.
2. Check the setup first: `python3 -I scripts/doctor.py` (needs `RPC_URL` set to an RPC for the target chain).
3. Work in `./work/<tag>/` (git-ignored). Never print or write the RPC key.
4. Never submit to Sourcify or any explorer without the user's explicit go.

Working on the kit itself: `python3 -I tests/test_kit.py` (needs `solc`; `--forge` adds a fuzz test). CI runs both.
