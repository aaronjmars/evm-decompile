# Work box runbook (any Linux VM; E2B example)

Everything that needs CPU (grid, brute force, fuzz) runs on one work box. Three options, same steps:

| Option | Create / upload / run / delete |
|---|---|
| This machine | no upload; needs a local solc of the exact version (`solc-select`, `svm` or the solc release binary) and Foundry |
| Any Linux x86-64 VM or container (cloud VM, Daytona, Docker, a server over SSH) | the provider's own commands, e.g. `scp` + `ssh`, or `docker run --platform linux/amd64` + `docker cp` + `docker exec` |
| E2B via the bundled `vm.py` | `vm.py create / put / exec / get / rm` (below). This skill was built and tested on E2B. |

Keys never enter the box: the RPC key stays on your machine, the chain data is fetched locally and uploaded.
For scale: a 2 vCPU cloud box at about 0.11 USD per hour covers most targets for cents.

```bash
K=<skill dir>/scripts                        # the scripts/ folder next to SKILL.md
V=$K/vm.py                                  # E2B example only: needs E2B_API_KEY and `pip install e2b`
T=$PWD/work/<tag>                           # the target dir (not a temp dir that gets cleaned)
```

The commands below use `vm.py`. On another box, swap each `vm.py put / exec / get / rm` for the provider's upload, run, download and delete.

## 1. Fetch locally (no box yet)

```bash
python3 -I $K/fetch_chain.py --address 0xADDR --out $T/chain --rpc "$RPC_URL"   # chain = the RPC's chain
python3 -I $K/fingerprint.py --runtime $T/chain/runtime.hex --creation $T/chain/creation_tx_input.hex \
  --chain-id <id from chain/meta.json> --address 0xADDR --out $T/fingerprint.json
```

Read `fingerprint.json` for the solc version. Keep the key in an env var; the scripts never print the RPC URL or write it to a file.

## 2. Create the box and upload

```bash
python3 $V create --name decomp-<tag> --timeout 180
mkdir -p $T/pack && cp -R $K $T/pack/kit && cp -R $T/chain $T/pack/chain && COPYFILE_DISABLE=1 tar --no-xattrs -czf $T/pack.tgz -C $T/pack .
python3 $V put decomp-<tag> $T/pack.tgz /home/user/pack.tgz               # vm.py put sends one file, so tar first
python3 $V exec decomp-<tag> -- 'mkdir -p ~/w && tar -xzf ~/pack.tgz -C ~/w && cp ~/w/chain/runtime.hex ~/w/ && cp ~/w/chain/creation.noargs.hex ~/w/ ; ls ~/w'
python3 $V exec decomp-<tag> -- 'bash ~/w/kit/vm_setup.sh 0.8.33'          # exact solc (+ Foundry release tarball, sha256 checked)
```

Pick the timeout to cover the whole job (it is a hard stop, `extend` resets it). Name the box `decomp-<tag>`; `vm.py ls` shows other sandboxes on the same account:
never touch them, only `rm` your own by exact name. The same rule holds on any provider.

## 3. Work loop

```bash
python3 $V put decomp-<tag> $T/Contract.sol /home/user/w/Contract.sol
python3 $V exec decomp-<tag> --cwd /home/user/w -- 'python3 -I kit/grid_compile.py --source Contract.sol --contract Target --solc ./solc --runtime runtime.hex --creation creation.noargs.hex --out r1'
python3 $V exec decomp-<tag> --cwd /home/user/w -- 'python3 -I kit/opdiff.py --target runtime.hex --candidate r1/best.runtime.hex --immutables r1/best.immutables.json'
```

Long jobs (brute force, big fuzz runs) go in with `nohup ... > log 2>&1 &` (the exec call returns at once), then poll with short calls:
`vm.py exec decomp-<tag> -- 'tail -3 ~/w/brute.log; ps -eo pid,etime,args | grep [s]elector_brute'`. A long silent exec stream can get cut by an idle timeout.
`vm_setup.sh` installs pycryptodome system-wide and checks `python3 -I -c 'import Crypto'`: a `pip install --user` copy sits in the user site, which `python3 -I` ignores. If the check failed, `selector_search.py` and `event_search.py` print a loud WARNING and use the 20k/s pure-Python keccak. It also builds `selector_brute_simd` / `selector_words_simd` when the CPU has AVX2 or AVX-512. `forge` is in `~/.foundry/bin`, not on the exec PATH: `export PATH=$HOME/.foundry/bin:$PATH`.
Use `--bg` only for servers. To stop a finished job, kill by exact PID (from the `ps` line, then `kill <pid>`), never `pkill`.

## 4. Bring results home and clean up

```bash
python3 $V get decomp-<tag> /home/user/w/Contract.sol $T/Contract.sol     # one file per get; tar the rest first
python3 $V exec decomp-<tag> -- 'cd ~/w && tar -czf out.tgz r* fuzz* *.log' && python3 $V get decomp-<tag> /home/user/w/out.tgz $T/out.tgz
python3 $V rm decomp-<tag>
python3 $V ls                                                              # confirm it is gone
```

Record the sandbox name, minutes and the cost estimate in `result.json`. Auto-stop note: E2B sandboxes killed on timeout lose all files (many providers do the same), download before.
