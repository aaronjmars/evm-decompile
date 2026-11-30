<p align="center">
  <img src="docs/assets/readme-hero.jpg" alt="evm-decompile: small wooden figures carry a glowing sealed box over paper dunes at dawn" width="100%" />
</p>

<p align="center">
  <strong>Star us&nbsp;❤️&nbsp;→</strong>&nbsp;&nbsp;
  <a href="https://github.com/aaronjmars/evm-decompile/stargazers"><img src="docs/assets/btn-star.svg" alt="Star evm-decompile on GitHub" height="34" align="absmiddle"></a>&nbsp;&nbsp;
  <a href="SKILL.md"><img src="docs/assets/btn-docs.svg" alt="evm-decompile docs" height="34" align="absmiddle"></a>&nbsp;&nbsp;
  <a href="https://www.aeon.fun"><img src="docs/assets/btn-site.svg" alt="aeon.fun" height="34" align="absmiddle"></a>&nbsp;&nbsp;
  <a href="https://x.com/aeonframework"><img src="docs/assets/btn-x.svg" alt="@aeonframework on X" height="34" align="absmiddle"></a>
</p>

<p align="center">
  <strong>Decompile &amp; verify any smart contract ⭐<br/>Real Solidity, byte-for-byte equal to what is on chain.<br/>Any EVM chain. Any coding agent.</strong>
</p>

> **▶ Install in one line:** `curl -fsSL https://raw.githubusercontent.com/aaronjmars/evm-decompile/main/install.sh | bash` (finds Claude Code, Codex, Gemini CLI, Cursor, OpenCode, Copilot and more), then see [Quick start](#quick-start).
>
> **🤖 No install?** Point any agent here: **read https://github.com/aaronjmars/evm-decompile/blob/main/SKILL.md and follow it to decompile and verify the contract I give you.**
>
> **Then just ask:** `Decompile and verify the unverified contract 0x... on Arbitrum.`

<div align="center">

[![stars](https://img.shields.io/github/stars/aaronjmars/evm-decompile?style=flat-square&label=stars&color=F4EFE1&labelColor=0d0c0a&logo=github&logoColor=F4EFE1)](https://github.com/aaronjmars/evm-decompile/stargazers)
[![forks](https://img.shields.io/github/forks/aaronjmars/evm-decompile?style=flat-square&label=forks&color=F4EFE1&labelColor=0d0c0a&logo=github&logoColor=F4EFE1)](https://github.com/aaronjmars/evm-decompile/network/members)
[![license](https://img.shields.io/badge/license-MIT-F4EFE1?style=flat-square&labelColor=0d0c0a)](LICENSE)
[![python](https://img.shields.io/badge/python-3.10+-F4EFE1?style=flat-square&labelColor=0d0c0a)](https://www.python.org/)
[![foundry](https://img.shields.io/badge/foundry-forge%20%2B%20cast-F4EFE1?style=flat-square&labelColor=0d0c0a)](https://getfoundry.sh)

</div>

---

## Why this exists

Most contracts people interact with every day have no published source. Explorers show raw bytecode, and auditors, integrators and users are left guessing what the code really does.

Classic decompilers (Heimdall, Dedaub, Panoramix) turn bytecode into **pseudo-code**: useful for a quick look, but it does not compile, cannot be tested, and you cannot know if it is right.

evm-decompile goes further. It produces **Solidity that compiles back to the exact deployed bytes**:

| | Classic decompiler | evm-decompile |
|---|---|---|
| Output | pseudo-code | real Solidity + a Foundry project |
| Compiles | no | yes, with the exact original compiler settings |
| Proven correct | no | byte-for-byte compare + 10,000-call fuzz test against the live contract |
| Explorer verification | no | Sourcify match (on your go) |
| What you can do with it | read it | read it, audit it, test it, fork it, run static analyzers on it |

Use it to:

- **Audit** a contract you hold funds in, or one in a bug bounty scope, with real tools (Slither, Foundry tests, fuzzers) instead of reading opcodes.
- **Verify** your own old deploys whose source or settings were lost.
- **Make a chain more transparent**: once on Sourcify, the source shows up for everyone.

## Quick start

**1. Install the skill**

```bash
curl -fsSL https://raw.githubusercontent.com/aaronjmars/evm-decompile/main/install.sh | bash
```

This puts the skill in `~/.agents/skills/evm-decompile` and links it into every agent it finds:

| Agent | Skills folder | Tested |
|---|---|---|
| Claude Code | `~/.claude/skills` | yes |
| Codex | `~/.codex/skills` | yes |
| OpenCode | `~/.config/opencode/skills` | yes |
| Factory Droid | `~/.factory/skills` | yes |
| pi | `~/.pi/agent/skills` | yes |
| Gemini CLI | `~/.gemini/skills` | not yet |
| Cursor | `~/.cursor/skills` | not yet |
| GitHub Copilot | `~/.copilot/skills` | not yet |

"Not yet" means the folder comes from public skill-folder lists, not a live run. If the agent does not pick the skill up, tell it to read `SKILL.md` (and please open an issue).

`bash install.sh --list` shows what it found; `--agent codex` installs for one agent only. Agent not listed? Clone the repo anywhere and tell the agent to read `SKILL.md`, or open the repo folder in it: [AGENTS.md](AGENTS.md) tells it what to do.

**2. Set an RPC URL and check your setup**

```bash
export RPC_URL="https://<an RPC for the contract's chain>"   # Alchemy, QuickNode, Infura, your own node...
python3 -I ~/.agents/skills/evm-decompile/scripts/doctor.py
```

`doctor.py` checks Python, Foundry, the RPC (it prints the chain it found, never the URL) and the optional parts, and says what to fix.

**3. Ask your agent**

Restart your agent (skills load at start), then ask in plain words:

- `Decompile and verify the unverified contract 0x... on Base.`
- `Rebuild the source of 0x... on Ethereum, but don't submit anything.`
- `Is 0x... on Polygon an OpenZeppelin ERC20? Recover its source.`

The agent works in `./work/<tag>/`, reports the match and which function names are real, then **stops and asks** before submitting to Sourcify.

### What you need

| Tool | Needed for |
|---|---|
| A coding agent: Claude Code, Codex, Gemini CLI, Cursor, OpenCode, Copilot, ... | runs the skill |
| [Foundry](https://getfoundry.sh) (`forge`, `cast`) | compile, fuzz test, submit to Sourcify |
| Python 3.10+ | helper scripts (standard library only, nothing to `pip install`) |
| An RPC URL in `$RPC_URL` for the contract's chain | read the contract and its deploy transaction (archive node recommended); the chain is detected from it |
| Optional: a Linux x86-64 VM or container (any cloud, Docker, a server over SSH) | run heavy compile grids and name searches off your machine. Built and tested on [E2B](https://e2b.dev): the bundled `vm.py` drives it with `$E2B_API_KEY` + `pip install e2b` |
| Optional: a C compiler | fast name brute-forcers (built for you inside the VM) |

No other API keys. Sourcify needs none.

### What to expect

- Small contracts (a few hundred bytes to ~2 KB) usually match in a few rounds, well under an hour.
- Large or via-IR contracts (5 to 8 KB) take more rounds and up to a few hours.
- On a small cloud VM, cost is usually cents per contract.

## How it works

When a contract is deployed, only its compiled bytecode goes on chain. Explorers show source only if someone uploads source that compiles to exactly that bytecode. This skill rebuilds that source.

1. **Fetch.** Pull the live code and the deploy transaction. Read the compiler version from the metadata at the end of the bytecode.
2. **Draft.** The agent reads the bytecode (functions, storage, constants, events) and writes a first `Contract.sol`. Known names come from signature databases; known libraries such as OpenZeppelin are copied in verbatim when they match.
3. **Compile grid.** Compile the draft with every likely compiler setting (optimizer on/off, runs, via-IR, EVM version).
4. **Diff loop.** Compare against the live bytes, find the first difference, fix the source, repeat (up to ~30 rounds, with an early stop when progress stalls).
5. **Prove.** Runtime and creation code must be identical except the metadata hash. A generated fuzz test then runs the rebuilt contract and the real one side by side, 10,000+ random calls, comparing results, storage and events.
6. **Verify.** Only when you say go: `forge verify-contract --verifier sourcify`, then check the live Sourcify record says `match`.

[SKILL.md](SKILL.md) holds the full flow and every gotcha found along the way. [references/](references/) has the settings grid, fuzz test design, matching playbook and VM runbook.

## Honest limits

- The source is **bytecode-identical, not the author's original**. Comments, variable names and internal structure are reconstructed.
- Function names not found in a database are brute-forced: they hash to the same 4-byte ID but are usually not the author's names. The report always says which names are real. Event names are proven by their full 32-byte hash.
- An event or custom error whose name no database knows can block a full match (its full hash must be found exactly). The agent then stops with a partial result and says what is missing.
- The metadata hash at the end of the bytecode never matches (it hashes the original source text), so Sourcify shows a partial `match`, not `exact_match`.
- Submitting to Sourcify is public and permanent. The skill always asks first.
- Proxies are untested.

## FAQ

**Which chains?** Any EVM chain that runs standard solc output: Ethereum, L2s (Base, Arbitrum, Optimism, Linea, Scroll...), sidechains and testnets. The chain comes from your RPC. Sourcify covers hundreds of chains; for the rest, the Foundry project works with the chain's own explorer verifier. Not supported: zkSync Era and other chains with their own compiler.

**Which agents?** Any agent that can run shell commands and read a file. Agents with skill support load it automatically after `install.sh` (tested: Claude Code, Codex, OpenCode, Droid, pi; Gemini CLI, Cursor and Copilot not yet); others just need to be told to read `SKILL.md`.

**Do I need E2B?** No. Small contracts run fine on your laptop. For heavy work any Linux VM or container works; E2B is just the one the bundled wrapper drives.

**Can I use the scripts without an agent?** Yes. Every tool in `scripts/` is a plain CLI with `--help` (fetch, fingerprint, grid compile, diff, disassemble, name search, fuzz test generation, local verify). The skill is the agent that strings them together.

**Will it submit anything on its own?** No. Nothing leaves your machine except RPC reads, optional VM work and signature lookups, until you approve the Sourcify submit.

**Where do my keys go?** They stay in env vars on your machine. They never enter the VM or any file, and the scripts never print the RPC URL.

## Layout

```
SKILL.md          the skill: flow, gotchas, sub-agent brief template
AGENTS.md         pointer for agents that open this repo directly
install.sh        installs for every agent found (--list, --agent NAME)
references/       settings grid, fuzz test design, matching playbook, VM runbook
scripts/          doctor (setup check), fetch_chain, fingerprint, grid_compile, compare, opdiff, variants, try.sh,
                  disasm (readable dump), symstack (symbolic stack trace: constructor arg map, one function's logic),
                  selector/event name search (Python + fast C, SIMD builds, event_brute + event_words),
                  gen_fuzz_test, verify_local,
                  vm_setup.sh (installs solc + Foundry in the VM by checksum), vm.py (E2B wrapper; any Linux box works)
tests/            test_kit.py on a fixture contract (needs a local solc; --forge also runs a fuzz test)
```

## Development

```bash
python3 -I tests/test_kit.py            # needs solc on PATH
python3 -I tests/test_kit.py --forge    # also runs a forge fuzz test
```

CI runs both on every push and pull request. See [CHANGELOG.md](CHANGELOG.md) for releases.

## License

MIT, see [LICENSE](LICENSE).
