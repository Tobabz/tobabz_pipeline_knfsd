# Targeted kernel fuzzing pipeline (S0 - S4)

A five-stage pipeline that turns a kernel source tree into judged sanitizer
reports for a network-facing kernel service. As shipped it targets the in-kernel
NFS server (`fs/nfsd`, `fs/lockd`, `fs/nfs_common`, `net/sunrpc`); the scope is
data in `0_Pipeline_Preparation/scope.json`. Each stage reads only the previous
stage's files, so a round can be stopped and resumed.

| Stage | What it does | Entry point |
|---|---|---|
| S0 | Attack-surface map: CodeQL call graph + gcov reach measured from live traffic | `0_Pipeline_Preparation/bin/01_config.sh` … `10_evidence.sh` |
| S1 | LLM triage + hunter agents propose candidate defects over the map; a pool merges and machine-checks them | `1_LLM_With_Static_Analyzer/bin/run_s1.sh` |
| S2 | LLM writes one exact harness, seed, and control per candidate, with an oracle (assert, probe, log, leak, sanitizer) | `2_LLM_Harness_Seed_Generator/bin/run_gen.sh` |
| S3 | Runs each harness on an isolated gcov worker; requires the expected function order and immutable trigger line in one execution | `3_LLM_Product_Testing/bin/gate.sh` |
| S4 | Runs the exact S2 seed on KASAN / KCSAN / KMSAN kernels, judges reports, and checks controls | `4_Targeted_Fuzzing/bin/fuzz.sh` |

`run.py` runs S1 - S4 as one round. S0 runs once per kernel configuration; a
ready-made S0 map is included, so you can start at S1.

## Requirements

- Linux host, `bash` 5, `python3` 3.12, `git`, `clang`/`llvm`, GNU `time` (`/usr/bin/time`)
- `qemu-system-x86_64`, `qemu-img`; about 20 GB RAM for two labs at once (sizes in `lab.json`)
- Kernel source at `0_Pipeline_Preparation/work/src/linux-7.4-rc4`, or set `KERNEL_SRC`
- Ubuntu cloud image at `0_Pipeline_Preparation/work/vm/resolute-cloudimg.img`
- CodeQL CLI 2.27.x at `0_Pipeline_Preparation/work/codeql/codeql/codeql` (only to rebuild S0)
- `codex` CLI on `PATH`, logged in (all LLM calls go through it)

## Setup

```sh
cd 0_Pipeline_Preparation
python3 -m venv work/venv && work/venv/bin/pip install lark interegular
(cd ql && codeql pack install)                      # only to rebuild S0
ssh-keygen -t ed25519 -N '' -f work/vm/lab_key      # host -> guest key
export LAB_SSH_PUBKEY=$PWD/work/vm/lab_key.pub
export MODEL=<codex model>                          # required, no default
cd .. && 2_LLM_Harness_Seed_Generator/bin/gen_tables.sh   # wire-format tables
```

## Build the labs

Each lab is a server and a client guest. Build the gcov lab first (S0 and S3),
then the sanitizer labs (S4).

```sh
cd 0_Pipeline_Preparation
bin/01_config.sh analysis config/gcov.config plain
bin/01_config.sh gcov     config/gcov.config gcov
bin/build_lab_kernel.sh gcov
vm/run-lab.sh up gcov && vm/fixture.sh gcov && probes/profile_facts.sh gcov
```

After S0 (or with the included map):

```sh
cd 0_Pipeline_Preparation
bin/kcsan_scope.py --apply                       # limit KCSAN to the S0 scope
S2=../2_LLM_Harness_Seed_Generator
$S2/bin/build_kernel.sh kasan                    # KASAN + kmemleak
$S2/bin/build_kernel.sh kcsan
$S2/bin/build_kernel.sh kmsan
vm/run-lab.sh down gcov
for k in kasan kcsan; do vm/run-lab.sh up $k; vm/fixture.sh $k; bin/lab_evidence.sh $k; done
../4_Targeted_Fuzzing/bin/build_kmemleak_test.sh kasan
../4_Targeted_Fuzzing/bin/labcheck.sh kasan all          # oracle positive controls
../4_Targeted_Fuzzing/bin/labcheck.sh kcsan leak_slab
```

KMSAN runs as a separate phase (it does not fit next to the others):

```sh
cd 0_Pipeline_Preparation
vm/run-lab.sh down all && vm/run-lab.sh up kmsan
vm/fixture.sh kmsan && bin/lab_evidence.sh kmsan
../4_Targeted_Fuzzing/bin/labcheck.sh kmsan leak_slab
```

An oracle without its `labcheck` record counts as *not measured*, not as
*nothing found*.

## S0 map

Included: `surface.jsonl`, `surface_meta.json`, `evidence/edges.jsonl`,
`evidence/ql/MANIFEST.json`. Use them as they are to start at S1. Its coverage
columns describe the lab it was measured in.

To rebuild for another kernel or scope (needs the gcov lab and CodeQL):

```sh
cd 0_Pipeline_Preparation
bin/02_extract.sh analysis && bin/03_validate.sh analysis
ql/run_extract.sh q_fns q_direct q_indirect q_alias q_stores q_argstores \
                  q_paramflow q_postgate q_diag
python3 ql/build_graph.py
bin/10_evidence.sh snapshot
probes/setup_pynfs.sh && probes/remeasure.sh
for t in evidence/gcov/*.tar.gz; do bin/04_gcov.sh "$(basename "$t" .tar.gz)"; done
bin/05_surface.sh
bin/09_async_entry.sh --out async_entry.json
bin/06_verify.sh --write-numbers
bin/06_verify.sh --promote          # replaces surface.jsonl only if verification passes
bin/07_coverage.sh && bin/08_entry_totals.sh
```

## Run a round (S1 - S4)

```sh
SELECT=fs/nfsd/nfs3xdr.c,fs/nfsd/nfs3proc.c python3 run.py   # chosen files
SELECT_ALL=1 python3 run.py                                  # whole S0 scope (many LLM calls)
ONLY=<cand-id>,<cand-id> python3 run.py                      # re-run named candidates
python3 run.py --check                                       # check closed rounds
```

`run.py` is restartable: the same command continues an interrupted round.

Between two rounds, build the deterministic hypothesis conclusions and S0 gaps from a
closed round (this makes no LLM call):

```sh
python3 bin/round_meta.py runs/round-N
# writes runs/round-N/meta/{conclusions.jsonl,s0_blanks.jsonl,manifest.json}
python3 bin/run_meta.py runs/round-N
# calls the meta agent once and writes meta/{commands,check.json,next/,history.jsonl,result.json}
```

Starting round N+1 uses round N's `meta/next` template. If `meta/result.json` is absent,
`run.py` runs this post-round meta step first; round 1 always uses v0.

Confirm reported pairs (no traffic, control, harness alone, trigger):

```sh
python3 bin/acceptance.py --round <round> --reported-ledger
R=runs/<round> bash 4_Targeted_Fuzzing/bin/confirm_queue.sh
R=runs/<round> bash 4_Targeted_Fuzzing/bin/confirm_pair.sh <cand-id> kasan
```

Optional: a declared control seed per reported pair (`2_LLM_Harness_Seed_Generator/bin/control_ask.py`),
and re-asking S1 when a candidate's location is wrong (`1_LLM_With_Static_Analyzer/bin/pool.py relocate`).

## Configuration

| Setting | Meaning |
|---|---|
| `0_Pipeline_Preparation/scope.json` | kernel directories in scope |
| `0_Pipeline_Preparation/lab.json` | lab guests, ports, memory, kernels and the oracles each carries |
| `0_Pipeline_Preparation/config/gcov.config` | kernel config the labs are built from |
| `KERNEL_SRC` | kernel tree path |
| `MODEL`, `EFFORT`, `TMO`, `TRIES` | codex settings (`MODEL` is required) |
| `CYBER` | optional; passed to codex only if set |
| `SELECT`, `SELECT_ALL`, `AGENTS` | S1 file prefixes, whole scope, hunter lenses (`memory lifetime concurrency`) |
| `PAR`, `S4_LIMIT`, `S4_BUDGET_MIN`, `RUNS_DIR` | round parallelism, S4 limits, round directory |
| `GCOV_PREFIX` | gcov path under debugfs, if not derived from `work/build/gcov` |

## Output

| Path | Contents |
|---|---|
| `runs/<round>/1_llm/` | S1 answers and the candidate pool |
| `runs/<round>/2_gen/` | harnesses and seeds |
| `runs/<round>/3_test/` | reach measurements and gate decisions |
| `runs/<round>/4_fuzz/` | S4 verdicts, dmesg and oracle output, `reported_ledger.json` |
| `runs/<round>/RESULT.md` | round summary |
