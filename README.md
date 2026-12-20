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
| S2 | LLM writes a harness and seed per candidate, with an oracle (assert, probe, log, leak, inject) | `2_LLM_Harness_Seed_Generator/bin/run_gen.sh` |
| S1-S4 | one round of the four stages as a LangGraph state graph (`run.py` is the plain-loop equivalent) | `run_graph.py` |
| S3 | Runs each harness on a gcov kernel; keeps it only if it reaches the target | `3_LLM_Product_Testing/bin/gate.sh` |
| S4 | Mutates seeds on KASAN / KCSAN / KMSAN kernels, judges reports, confirms them | `4_Targeted_Fuzzing/bin/fuzz.sh` |

`run.py` runs S1 - S4 as one round. S0 runs once per kernel configuration; a
ready-made S0 map is included, so you can start at S1.

## Requirements

- Linux host, `bash` 5, `python3` 3.12, `git`, `clang`/`llvm`, GNU `time` (`/usr/bin/time`)
- `qemu-system-x86_64`, `qemu-img`; about 20 GB RAM for two labs at once (sizes in `lab.json`)
- Kernel source at `0_Pipeline_Preparation/work/src/linux-7.3.1`, or set `KERNEL_SRC`
- Ubuntu cloud image at `0_Pipeline_Preparation/work/vm/resolute-cloudimg.img`
- CodeQL CLI 2.27.x at `0_Pipeline_Preparation/work/codeql/codeql/codeql` (only to rebuild S0)
- Python 3.12 with the LangChain runtime from `requirements-langchain.txt` (LangChain + LangGraph + LangSmith; LLM calls no longer go through the `codex` CLI)

## Setup

```sh
cd 0_Pipeline_Preparation
python3 -m venv work/venv && work/venv/bin/pip install lark interegular -r ../requirements-langchain.txt
work/venv/bin/pip install pytest                    # only for the test suite
(cd ql && codeql pack install)                      # only to rebuild S0
ssh-keygen -t ed25519 -N '' -f work/vm/lab_key      # host -> guest key
export LAB_SSH_PUBKEY=$PWD/work/vm/lab_key.pub
export MODEL=<model>                                 # required, no default (e.g. gpt-6.3-astra)
cd .. && 2_LLM_Harness_Seed_Generator/bin/gen_tables.sh   # wire-format tables
```

### LLM runtime (LangChain, LangGraph, LangSmith)

All LLM calls go through the `langorch/` package at the repo root:

- **LangChain** - `ChatOpenAI` over an OpenAI-compatible endpoint, with
  structured output constrained by the existing JSON schemas
  (`with_structured_output(method="json_schema")` for S2 generation, and the
  same schema through `ToolStrategy` in the S1 tool-calling agent).
- The S1 role prompts describe a read-only lookup tool over the kernel source
  tree (the old wrapper granted that with `codex exec --add-dir $SRCDIR`).
  The S1 call is therefore a LangChain `create_agent` loop with three read-only
  tools, confined to `KERNEL_SRC` (default
  `0_Pipeline_Preparation/work/src/linux-7.3.1`): `read_kernel_file`
  (numbered `NNNN| ` lines), `grep_kernel` (`grep -rInE`) and
  `list_kernel_dir`. Lookup counts are logged per attempt in `<base>.log`
  (`lookups read_kernel_file=1 ...`). The tree must exist: if it is missing the
  S1 entry refuses to run (the role prompts expect the lookup tool) unless
  `LANGORCH_ALLOW_NO_KERNEL=1` explicitly allows single calls without tools.
  There is no shell and nothing can be written or executed.
- **LangGraph** - the per-prompt call fan-out is a `StateGraph` map-reduce
  (`Send` per pending prompt, then a reducer) compiled with an async SQLite
  checkpointer in the runtime state directory (`LANGORCH_STATE_DIR`, else
  `<RUNS_DIR or runs>/.langgraph/`), never in `<out_dir>` (round output dirs
  are hash-frozen into `closed.json`). `PAR` maps to the graph's
  `max_concurrency`. S1 starts every hunter lens at once (`AGENTS`), each as
  its own LangGraph fan-out capped at `PAR`, so up to `|AGENTS| x PAR` hunt
  calls run concurrently; S2 is one fan-out capped at `PAR`. `run_graph.py`
  puts the round stages (S1 -> S4 -> diag -> rederive) in a LangGraph graph as
  well and reuses the `run.py` stage functions, so resume (`round.json`),
  `RESULT.md` and `closed.json` behave the same as with `run.py`.
- The two old shell entry points are thin shims into the package and keep
  their names and arguments: `1_.../bin/run_codex.sh` -> `python -m langorch
  codex ...`, `2_.../bin/run_gen.sh` -> `python -m langorch gen ...`. The
  shims pick `$LANG_PYTHON` (or `$PYTHON`), else `0_Pipeline_Preparation/work/venv/bin/python`,
  else `python3`.
- The on-disk contracts stay as before: `run.json`/provenance stamps,
  `tokens.jsonl` (now with the input/output token split), `failures.jsonl`,
  `.calls`, `.stop`, `HALT.json`, `call/<base>.json`, `<base>.log`, and the
  LLM gate (`bin/llm_gate.py`). Failure kinds keep their names
  (`cyber_filter`, `usage_limit`, `auth`, `connection`, `timeout`,
  `bad_json`, `other`) and are classified from LangChain/OpenAI exceptions
  (an upstream `cyber_policy` or `content_policy_violation` response is
  recorded as `cyber_filter`; a provider/client timeout is a retryable
  `connection` problem). The local whole-call `TMO` cut is the only `timeout`
  kind that drives the S2 trim/effort-ladder/`timeout_exhausted` path. Answers
  are validated against the role's JSON schema before being accepted, so a
  malformed object is `bad_json` and never a successful answer. Resume treats
  `<base>.json` as done only when it parses as a JSON object (the old wrapper
  checked non-empty only), so a corrupt partial file is called again.
- `run.py`, `gate.sh`, `bin/rederive.py` need no change; `run_s1.sh` only
  extends its live-call debt guard to recognise `langorch codex` processes.
- The provenance builder id includes the `langorch/` modules. Outputs stamped
  before this port therefore fail the provenance admission check on purpose
  (the model call code changed); start a new round or clear that stage's
  output instead of mixing stamps.
- `python -m langorch tracing-status` prints whether LangSmith is on.

**Endpoint.** `OPENAI_BASE_URL` / `OPENAI_API_KEY` choose the OpenAI-compatible
endpoint. When neither is set, the client falls back to the local gateway
`http://127.0.0.1:10100/v1` with the dummy key `local` (the gateway the codex
CLI was configured against accepts any bearer token). `LANGORCH_BASE_URL`
overrides both. Chat Completions vs the Responses API can be chosen with
`LANGORCH_USE_RESPONSES_API=0|1` (default `1`; both were verified against the
gateway). `CYBER=standard|daybreak_blue|daybreak_red` is sent as the Responses
API top-level `access_programs: {"cyber": CYBER}` field on every S1 and S2
model call (the LangChain counterpart of `codex exec
--cyber-access-program`); when it is set the client always uses the Responses
API. An invalid value fails before any call. `run.json` records the requested
program in `cyber_access`. Without `CYBER` the field is omitted.

**LangSmith tracing** is opt-in and off unless both a flag and a key are set:

```sh
export LANGSMITH_TRACING=true
export LANGSMITH_API_KEY=<your key>
export LANGSMITH_PROJECT=tobabz-knfsd          # optional, this is the default
# export LANGSMITH_ENDPOINT=...               # optional, for a self-hosted instance
python -m langorch tracing-status
```

When enabled, model calls are traced by LangChain and non-model steps
(graph nodes, prompt spans) use `langsmith.trace`; run names, tags and
metadata carry the stage, role, agent/lens, prompt name, model, effort and
attempt outcome, never credentials. Without a key no trace export is
attempted.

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
$S2/bin/build_kernel.sh kasan                    # KASAN + kmemleak + fault injection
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
`python run_graph.py` takes the same environment and drives the same stage
functions through a LangGraph state graph, with the same resume and
`--check` behaviour.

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
| `MODEL`, `EFFORT`, `TMO`, `TRIES` | LLM settings (`MODEL` is required; `EFFORT` overrides the S2 generation effort, S1 role efforts are fixed in `langorch/config.py`) |
| `OPENAI_BASE_URL`, `OPENAI_API_KEY` | OpenAI-compatible endpoint and key (defaults: local gateway `http://127.0.0.1:10100/v1`, dummy key `local`) |
| `LANG_PYTHON` | interpreter for the `langorch` shims (else repo venv python, else `python3`) |
| `LANGORCH_STATE_DIR` | LangGraph checkpointer database directory (default `<RUNS_DIR or runs>/.langgraph`) |
| `LANGORCH_ALLOW_NO_KERNEL` | `1` lets S1 run single calls without the kernel tree lookup tools (default refuses) |
| `CYBER` | `standard`, `daybreak_blue` or `daybreak_red`; sent as Responses API `access_programs.cyber` on S1/S2 calls and recorded in `run.json` (`cyber_access`) |
| `LANGSMITH_TRACING`, `LANGSMITH_API_KEY`, `LANGSMITH_PROJECT` | opt-in LangSmith tracing (off without a key) |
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
