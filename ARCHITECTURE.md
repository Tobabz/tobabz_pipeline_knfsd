# Architecture

This document describes how the pipeline is put together: what each stage
does, which files cross the boundary between stages, and where a candidate
can be dropped. Installation and the commands to run it are in
[README.md](README.md); this file is about the design.

The shape of the whole thing is one rule: **a stage writes files, and the
next stage reads only those files.** No stage calls into another, nothing is
passed in memory, and every number in a result can be traced back to the
file it came from. That is what makes a round restartable, and what makes it
possible to re-run one stage against the output of an older one.

A second rule follows from the first: **a machine decides, and it records
why.** Every drop has a reason string and the file it was written to. An LLM
is asked for text (where to look, what to send), never for a verdict.

---

## 1 The whole picture

```mermaid
flowchart TD
    subgraph S0 ["S0 - the map (by hand, once per kernel configuration)"]
        K[kernel source] --> CQ[CodeQL extraction<br/>ql/q_*.ql]
        K --> GC[gcov labs + protocol probes<br/>probes/run_e3.sh]
        DT[declared tables<br/>evidence/*_tables.jsonl] --> BG
        CQ --> BG[build_graph.py]
        GC --> SF
        BG --> SF[surface.py<br/>E1 + E2 + E3]
        SF --> VF{verify.py --promote}
        VF -->|passes| MAP[(surface.jsonl<br/>evidence/edges.jsonl)]
    end

    subgraph S1 ["S1 - find candidates (LLM)"]
        MAP --> TR[bundle.py triage-prompts]
        TR --> TRL[[triage call]]
        TRL --> BU[bundle.py build]
        BU --> HU[[hunt call, one per lens]]
        HU --> PO[pool.py ingest + recheck + fold]
        PO --> FS[(export/for_s2.jsonl)]
    end

    subgraph S2 ["S2 - harness and seeds (LLM)"]
        FS --> GP[gen_prompts.py]
        GP --> GL[[generation call]]
        GL --> BH[build_harness.py + seed.py<br/>oracle injection]
        BH --> HS[(2_gen/harness/*.json<br/>2_gen/seeds/*/0001.json)]
    end

    subgraph S3 ["S3 - does it reach? (gcov lab)"]
        HS --> ME[measure.sh<br/>run_harness.py + gcov_calls.py]
        ME --> GA{gate.sh}
        GA -->|pass| OK[(3_test/gate/*.jsonl<br/>3_test/reach/*.json)]
        GA -->|fail| RP[retry_prompt.py] -.->|regenerate| GL
    end

    subgraph S4 ["S4 - shake it and judge (sanitizer labs)"]
        OK --> MU[mutate.py]
        MU --> FZ[fuzz.sh: send, observe, classify]
        FZ --> OR{oracle.py<br/>target / in_scope<br/>out_of_scope / background}
        OR --> VD[(4_fuzz/fuzz/*.json)]
        VD --> AC[acceptance.py<br/>reported_ledger.json]
        AC --> CF[[confirm_pair.sh]]
    end

    VD --> DG[diagnose.py<br/>diag/*.json]
    GA -->|record_path_wrong| RR[rederive.py] -.->|once per candidate| HU
    AC --> RES[(RESULT.md)]
    DG --> RES
```

### What crosses each boundary

| file | written by | read by | what it carries |
|---|---|---|---|
| `0_Pipeline_Preparation/surface.jsonl` | S0 `surface.py`, promoted by `verify.py` | S1-S4 | one row per function of the scope: the gate in front of it, whether a packet was measured reaching it, coverage, where it sits in the pipeline |
| `0_Pipeline_Preparation/evidence/edges.jsonl` | S0 `build_graph.py` | S1 `bundle.py` | the call graph bundles and caller chains are cut from |
| `runs/<round>/1_llm/pool/export/for_s2.jsonl` | S1 `pool.py export` | S2 | the ranked queue of candidate records that passed every machine verdict |
| `runs/<round>/2_gen/harness/<cand>.json`, `.../seeds/<cand>/0001.json` | S2 `build_harness.py`, `seed.py` | S3, S4 | the requests to send, the identities, the oracle, the mutation strategy |
| `runs/<round>/3_test/gate/<cand>.jsonl`, `.../reach/<cand>.json` | S3 `gate.sh` | S4 | the decision, and the transcript with the per-function call counts behind it - S4 reads both |
| `runs/<round>/4_fuzz/fuzz/<cand>.<kernel>.json` | S4 `fuzz.sh` | ledger, `diagnose.py` | the verdict for one pair, the variants run, what the oracles saw |
| `runs/<round>/4_fuzz/reported_ledger.json` | `bin/acceptance.py` | `confirm_queue.sh`, `RESULT.md` | one row per reported pair, and which pairs still need a confirming run |

A **pair** is one candidate against one sanitizer kernel (`<cand>.<kernel>`);
S4 and everything after it works in pairs, because the same candidate can be
judged on more than one kernel.

### A round: `run.py`

`run.py` drives S1 to S4 as one round. S0 is not part of a round - it is run
by hand and its output is reused by every round.

```
runs/<round>/round.json      the step marks, the selector and the state
runs/<round>/round.log       what happened, in order
runs/<round>/closed.json     written when the round is finished
runs/<round>/RESULT.md       the round's own report, generated from the files
```

1. `resolve_round()` picks the round directory (the next number under
   `runs/`, or the one being carried on) and `s0_ready()` refuses to start
   without a promoted map.
2. The steps run in order: **s1 -> s2 -> s3 -> s4 -> diag -> rederive**, then
   `write_result()`.
3. Each finished step is written into `round.json` by `mark()`. On the next
   run `is_done()` skips it, so **the same command continues an interrupted
   round**. A step that fails stops the round, writes a partial `RESULT.md`
   and returns non-zero; nothing is rolled back.
4. When the round finishes, `freeze()` records the hash of every file under
   the round directory in `closed.json`. `closed_drift()` compares that
   record on a later start and refuses to re-open a closed round whose
   output has changed, so a `RESULT.md` cannot mix two points in time.
   `run.py --check` runs that comparison over all closed rounds.

**The LLM gate.** Every LLM call - S1's triage and hunt, S2's generation,
S3's feedback, the control call, the relocation call - goes through
`bin/llm_gate.py`. There is **one gate per round**: `check` before a call
(it refuses if the round is halted), `note` after it (it counts the result
and can close the gate), `halt` to close it by hand, and `open`, `budget`, `status` and `path` to
re-open it, read the budget, show the state and name the file. One stage
hitting a provider limit therefore stops the round rather than letting the
other stages keep calling. `langorch.runner` appends one row per attempt to
`runs/<round>/tokens.jsonl` (the input/output split comes from the LangChain
response; `bin/tokens.py` is kept for logs from older codex runs).

**Parallelism.** `PAR` is the per-fan-out limit (the LangGraph graph's
`max_concurrency`). In S1 `run_s1.sh` starts all hunter lens processes at once
(`AGENTS`: memory/lifetime/concurrency), each a LangGraph fan-out capped at
`PAR`, so up to |AGENTS|×PAR calls run concurrently; S2 is one fan-out capped
at `PAR`. S3 is serial, because it owns the gcov lab. S4 runs one **lane per kernel**
(`run_lanes()`), and inside a lane the pairs run one after another;
`S4_SERIAL=1` runs the lanes one after another instead of concurrently.

**Lab phases.** Each kernel carries a `lab_phase` in `lab.json`. `run.py`
brings up phase 1 (the sanitizer labs that fit together) with `up all` and
leaves phase 2 for a separate pass, because the guests do not all fit in
host memory at once. Before a lane starts, `lab_fit()` compares the
declared size of each lab (`lab_mb()`) against what is left of
`host_mb()` - `MemTotal` from `/proc/meminfo` - minus `HOST_RESERVE_MB`, and a lane that
finishes brings its lab down so the next one has room.

### The LLM runtime: `langorch/`, LangGraph, LangSmith

The two files that used to hold the call loop as bash are now thin shims into
the `langorch/` package: `1_/bin/run_codex.sh` execs `python -m langorch
codex ...`, `2_/bin/run_gen.sh` execs `python -m langorch gen ...`. Their
arguments and environment names are the same and the on-disk output names and
shapes are kept; the intentional differences (schema validation, failure
classification, resume validity check, provenance id) are listed in README.

| file | role |
|---|---|
| `langorch/llm.py` | LangChain `ChatOpenAI` over an OpenAI-compatible endpoint. S2 (and S1 only with `LANGORCH_ALLOW_NO_KERNEL=1`): `with_structured_output(method="json_schema", include_raw=True, strict=True)` against the existing `schemas/*.json`. S1 with `KERNEL_SRC` present (otherwise it refuses): a LangChain `create_agent` loop with the read-only kernel lookup tools (`read_kernel_file`, `grep_kernel`, `list_kernel_dir`, confined to the tree) and `ToolStrategy(schema)` for the answer - the counterpart of `codex exec --add-dir $SRCDIR`. Token usage is summed over the agent's AI messages; lookup counts are logged. Failure classification from LangChain/OpenAI exceptions into the gate's kinds (`cyber_policy` -> `cyber_filter`) |
| `langorch/runner.py` | one prompt: message construction, timeout, retries, schema validation of the parsed answer, trim/effort ladder (S2), gate check/note, `tokens.jsonl`, `failures.jsonl`, `.calls`, `.stop`, `HALT.json`, `call/<base>.json`, `<base>.log`, atomic `<base>.json` write |
| `langorch/graph.py` | LangGraph `StateGraph`: `plan` -> `Send` per pending prompt -> `call_one` -> `reduce`; compiled with `AsyncSqliteSaver` in the runtime state dir (`LANGORCH_STATE_DIR`, else `<RUNS_DIR or runs>/.langgraph/`, never in `<out_dir>`), `max_concurrency=PAR` |
| `langorch/app.py` | the S1 role runner and the S2 runner: system-prompt composition, `stamp_run.py`, preflight and `PREFLIGHT_CMD`, HALT files, exit codes |
| `langorch/cli.py` | `python -m langorch codex|gen|tracing-status` |
| `langorch/tracing.py` | opt-in LangSmith: `LANGSMITH_TRACING` + `LANGSMITH_API_KEY` gate, `call_config()` run names/tags/metadata, `ltrace()` spans for non-model steps |
| `run_graph.py` | round-level LangGraph state graph wrapping the `run.py` stage functions (`prepare -> s1 -> s2 -> s3 -> s4 -> diag -> rederive -> finish_ok`, failing step -> `finish_fail`); same resume, `RESULT.md` and `closed.json` rules, checkpointer in the runtime state dir (`rounds.sqlite3`) |

Resume still keys on the answer files: `plan` filters out prompts whose
`<base>.json` already parses as a JSON object. Checkpointer databases live
outside `<out_dir>` in the runtime state dir, so `closed.json` never hashes
SQLite bytes. Answers are validated against the role's JSON schema in the
runner before they are accepted; only an explicit refusal signal or a
provider error is classified from the message, never prose inside a malformed
answer. Tracing is off - and no export is attempted - unless both a tracing
flag and an API key are set. The codex CLI is no longer on the call path;
`CYBER` (`standard`, `daybreak_blue` or `daybreak_red`) is sent as the Responses
API top-level `access_programs: {"cyber": CYBER}` field on every S1/S2 model
call through `ChatOpenAI(extra_body=...)`, and `run.json` records it in
`cyber_access`. Setting it forces the Responses transport; without `CYBER` the
field is omitted.

---

## 2 The stages

### S0 - the attack-surface map

**Purpose.** Produce one row per function of the scope, saying what stands
in front of that function (authentication, the export, a file handle),
whether a packet was ever measured reaching it, and how much of it ran. S1
reads nothing else about the kernel.

**Inputs**

| input | what it is |
|---|---|
| the kernel source tree | `KERNEL_SRC`, or `work/src/<tree>` |
| `scope.json` | the directories and files that are "the surface"; `bin/scopelib.py` is the only reader |
| `config/gcov.config` | the kernel configuration the labs are built from (an input - no stage generates it) |
| `evidence/entry_tables.jsonl`, `ops_tables.jsonl`, `pipeline.jsonl`, `boundary.jsonl`, `entry_tables_excluded.jsonl` | the declared tables: dispatch tables, the pipeline stages and the auth/export boundary, written by hand from the kernel source with a quote per row |

**Order**

| step | what it does | output |
|---|---|---|
| `bin/01_config.sh <build> <config> [gcov\|plain]` | writes a build configuration (plain for extraction, gcov for measurement) | `work/build/<build>/.config` |
| `bin/02_extract.sh` | CodeQL database build | `work/db/<build>` |
| `bin/03_validate.sh` | checks the database really holds the scope | report on stdout |
| `ql/run_extract.sh q_fns q_direct q_indirect q_alias q_stores q_argstores q_paramflow q_postgate q_diag` | the nine queries: functions, direct and indirect calls, function-pointer aliases, stores, argument stores, parameter flow, post-gate sites, diagnostics | `work/ql/out/*.csv` |
| `ql/build_graph.py` | joins the CSVs with the declared tables into the graph and the reachability evidence | `evidence/edges.jsonl`, `paths.jsonl`, `reach.jsonl` and the gate inputs |
| `probes/setup_pynfs.sh`, `probes/run_e3.sh`, `probes/remeasure.sh` | drives the protocol from the client guest: the QA sets (ordinary traffic per version and operation) and the PA sets (pre-authentication traffic) | `evidence/gcov/<label>.tar.gz` |
| `bin/04_gcov.sh <label>` | unpacks one measurement and turns it into per-function call counts | `evidence/gcov/<label>.funcs.jsonl` |
| `bin/05_surface.sh` (`bin/surface.py`) | combines **E1** (static: the graph and the declared tables), **E2** (what the extraction says is reachable) and **E3** (what was measured running) into the map | `surface.jsonl.new`, `surface_meta.json.new`, `out_of_scope_reach.jsonl.new` |
| `bin/09_async_entry.sh --out async_entry.json` | the entry points no client can drive (RPC completion callbacks), with the criterion and the map hash they were decided against | `async_entry.json` |
| `bin/06_verify.sh --write-numbers` then `--promote` | an independent re-derivation (`bin/verify.py`) compares what it computes against the recorded numbers and **only then** moves `surface.jsonl.new` into place | `surface.jsonl`, `evidence/s0_numbers.md` |
| `bin/10_evidence.sh snapshot` | freezes the extraction CSVs and records their hashes | `evidence/ql/MANIFEST.json`, `evidence/ql/extract.tar.gz` |
| `bin/07_coverage.sh` | the coverage tables for reading | markdown on stdout |
| `bin/08_entry_totals.sh` | the entry-point totals | markdown on stdout, written to a file with `--write` |

**The map's columns** (`surface.jsonl`, 33 of them). The ones the later
stages act on: `fn`, `file`, `line`; `gate` (**G0** a peer absent from the
export reaches it, **G1** client mapping must pass first, **G2** every path
goes through the export and file-handle checks) with `gate_src`; `bypass` (a
mechanism that reaches the code before authentication, or null); `phase`
(pre/post authentication); `prog`/`ops` (which RPC program and operation
reach it); `e3` (`confirmed` when execution was observed, `unconfirmed` when
it never ran across the probe sets, `background`); `cov` (line and branch
percentages) and `cov_attempted`; `reach` (`direct`/`table` = strong static
evidence, `approx` = a function-pointer approximation) and `path_id`;
`min_depth`; `stage`/`stage_hint` (where in the request pipeline it sits);
`runtime_gate` and `src_gate` (a configuration or source condition in front
of it); `probe_id` (which probe sets reached it); `tags` (reachability and
environment marks such as async or background); `subsys`.

**Gates.** `build_graph.py` stops when a declared row has no counterpart in
the extraction (`entry_coverage_unexplained`) - the declaration and the
extraction are not allowed to drift apart silently. `verify.py --promote`
stops if its own derivation disagrees with the recorded numbers, if
`async_entry.json` does not regenerate identically, or if a row claims both
"observed running" and "no packet reaches it".

**LLM calls.** None. S0 is measurement and static analysis only.

### S1 - from the map to candidate records

**Purpose.** Decide where to look, read that code with an LLM, and turn what
comes back into records a machine can check.

**Input.** `surface.jsonl`, `evidence/edges.jsonl`, the kernel source (read
only), and the selector: `SELECT` (a comma-separated list of path prefixes)
or `SELECT_ALL=1`; `AGENTS` picks the lenses (default `memory lifetime
concurrency`).

**Order** (`bin/run_s1.sh`)

1. `bundle.py stale` - which selected files' S0 facts changed since the last
   round, so unchanged work can be reused.
2. `bundle.py triage-prompts` - one prompt per file (or per chunk, split at
   function boundaries), with the source numbered line by line and the S0
   facts for every function in range.
3. **triage call** (`bin/run_codex.sh`, shim to `langorch codex`): `prompts/triage.md` +
   `agents/triage/AGENTS.md`, answer checked against `schemas/triage.json`,
   then `verify.py triage`.
4. `bundle.py build` - turns the hypotheses into bundles: the code ranges to
   read together, the outgoing calls at depth 1, the structs, one-line
   contracts for generic kernel helpers (`bin/contracts.json`,
   `bin/cfuncs.py`), and the S0 facts. `verify.py bundles` and
   `verify.py pool` check them before any model is called.
5. **hunt call, once per lens per bundle**: `prompts/hunt.md` +
   `agents/common.md` + the lens file (`agents/memory`, `lifetime`,
   `concurrency`, ...), answer checked against `schemas/hunt.json`, then
   `verify.py hunt`. The oracle policy block in the prompt is generated from
   `lab.json` by `bin/oracle_policy.py`, so a model can only offer oracle
   kinds this round can actually judge.
6. `pool.py ingest` then `recheck`, `fold` and `export`.

**The four machine verdicts** (`pool.py`, recomputable at any time):

| verdict | what it checks | where a failure goes |
|---|---|---|
| `cite` | every quoted line is byte-for-byte what that file holds (`bin/cite.py`) | `rejected.jsonl` with the reason |
| `map` | the `fact` block the record was written against is still the current map (`map_version`) | a `map` row in `rejected.jsonl`; the file it came from is offered again |
| `oracle` | the record names an observation a machine can make, and this lab can route it | `unverifiable.jsonl` when there is none |
| `scope` | the **trigger** is packets only - every step is an RPC, with a caller chain, and its program agrees with the map (`check_scope`) | `rejected.jsonl` with the reason |

Whether the **location** is inside the scope is a separate check
(`check_in_scope`), and it is acted on in two other places: the export
filter leaves such a candidate out of the queue, and S3's own guard skips it
- which is also where the relocation path below starts.

`fold` writes `candidates.jsonl` (idempotent), `export` writes the ranked
queue `export/for_s2.jsonl`. Ranking combines the record's own confidence
with the S0 facts (a bypass outranks G0, which outranks observed execution).
`recheck_bundles.jsonl` lists bundles whose every candidate dropped out, so
that bundle × lens can be read again.

**Rollback.** A record whose location is outside the scope while its quotes
are inside it goes through `pool.py relocate` -> `relocate-prompts` -> a
relocate call (`agents/relocate`, `schemas/relocate.json`) ->
`relocate-apply`, which can move the location to the in-scope caller. The
answer is quote-checked like any other.

### S2 - harness and seeds

**Purpose.** Turn a record into the actual requests to send, in the lab's
protocol language, with an oracle a machine can read.

**Input.** `export/for_s2.jsonl`, the wire-format tables
(`out/xdr/*.json`, generated by `bin/gen_tables.sh` from `xdr/*.x` and the
kernel's own `xdrgen`), the role table `xdr/field_roles.json`, and
`lab.json`.

**Order**

1. `bin/off_profile.py` sets aside candidates outside the target profile
   (a facility the lab does not have, a link-layer input, the client side of
   the protocol). Not a failure, and recorded as such.
2. `bin/gen_prompts.py` writes one prompt per candidate: the record, the
   lab's facts, the fields of the procedures involved with their roles and
   bounds, the response fields an assertion may use, the available oracle
   kinds, the slab caches and fault-injection points the lab actually has.
3. **generation call** (`bin/run_gen.sh`, shim to `langorch gen`): `agents/gen/AGENTS.md` +
   `schemas/gen.json`. A preflight static check runs on the first answer
   before the rest are started.
4. `bin/build_harness.py` + `bin/seed.py` assemble the harness and the seed
   from the answer: identities and slots, steps and their encoded
   arguments, teardown, the contending step, the repeat blocks, and the
   mutation strategy. `bin/xdr.py`/`xdr_tables.py` do the encoding;
   `bin/trim_prompt.py` shortens a prompt that was cut by a limit.
5. Oracle injection, one module per kind:

| kind | module | what it is |
|---|---|---|
| `sanitizer` | routed by `lab.json` `oracle_match` | the kernel prints a report; the prefix picks the kernel |
| `assert` | `bin/assert_oracle.py` | a machine computes an expression over the response, against a control variant |
| `probe` | `bin/probe_oracle.py` | kernel state read through the guest's tracefs (kprobe, kretprobe, tracepoint) or a slab object count |
| `leak` | `bin/probe_oracle.py` | kmemleak, with the allocation's stack through the target function |
| `inject` | `bin/inject_oracle.py` | the kernel's own fault injection (failslab, fail_function) |
| `log` | `bin/log_oracle.py` | a kernel log line that fires only under the trigger |
| `none` | `bin/no_oracle.py` | the model must say why each kind cannot see it; the machine compares those reasons against the lab's measured facts |

**Gates.** The answer must satisfy `schemas/gen.json` and then the static
checks: only declared fields and listed enum values, byte fields in hex of
even length, no field the harness fills itself, no identity slot written as
bytes, the step count and order unchanged, teardown clearing every slot the
steps used, a control that differs from the trigger in bytes and still
encodes. A candidate whose oracle routes to no enabled kernel is **parked**
with the reason - not a refutation.

**Retry.** `run.py` runs `s2_fix_rejected()`: a static refusal is fed back
and the call repeated, up to a limit, since no measurement budget was spent.

### S3 - does the harness reach the target?

**Purpose.** Measure, in a gcov kernel, whether the harness actually drives
the path the record claims. A harness that never reaches the function cannot
refute anything.

**Order** (`bin/gate.sh` per candidate)

1. The scope guard: the candidate's location is checked against the S0 scope
   (`scopelib.py`), and an out-of-scope location is recorded and skipped.
2. `bin/measure.sh` - isolates the previous candidate's state, resets gcov,
   runs the harness (`bin/run_harness.py`: identities, connections, overlap
   groups, repeat blocks, callbacks, the deferred wait), collects gcov and
   isolates again. The order is recorded with the measurement.
3. `bin/gcov_calls.py` turns the collected `.gcda` into per-function and
   per-line call counts for the declared targets.
4. The gate decides: `gate=pass` when every declared target function was
   reached, with the step statuses matching what the record said; otherwise
   it ranks what did happen (drove the path / did not drive it) and records
   the first step that disagreed.

**Outputs.** `3_test/reach/<cand>.json` (the transcript and the per-function
counts), `3_test/gate/<cand>.jsonl` (one line per attempt, the decision last)
and `3_test/gate/given_up.jsonl` (one shared file, a row per candidate that
ran out of tries, with the kind of giving up). S4 reads the gate decision and
the reach record together; `rederive.py` reads the `record_path_wrong` rows
of `given_up.jsonl`.

**Rollback to S2.** `bin/retry_prompt.py` builds a feedback prompt from the
measurement - what each step answered, which functions were not reached,
which branch in front of the target never turned - and `run.py` sends it
back for regeneration (`MAX_RETRY`, and only for a candidate whose reach
improved). The provenance stamp is part of the count, so a candidate is not
re-tried against the same code and the same input twice.

### S4 - shake it and judge

**Purpose.** Mutate the admitted seeds against sanitizer kernels and decide
what the kernel's own reports mean.

**Order** (`bin/fuzz.sh`, one pair at a time)

1. **Variants.** `bin/mutate.py` generates them: the strategy S2 wrote runs
   first (the only axis that knows the candidate), then the seed values, the
   identity slots, the time axis (waits, connection counts, overlap
   windows), and the general sweep. The order is the budget - what is first
   runs first.
2. **Baseline.** The pair's dmesg is recorded in full before the harness
   sends anything, so a report that the facility itself produces can be told
   from the pair's own.
3. **Per variant.** The harness is sent with that variant;
   `bin/observe.sh` and the oracle modules read what came back - the
   response for an assertion, tracefs for a probe, `/proc/slabinfo` for a
   slab count, kmemleak for a leak, the kernel log for a log oracle.
   `bin/hang_probe.sh` watches for a server that stops answering.
4. **Classification.** `bin/oracle.py` tells the reports into four strands:
   **target** (the function the oracle names is on the stack - the pair stops
   there and is reported), **in_scope** (a function inside the S0 scope is on
   the stack but it is not this candidate's target), **out_of_scope** (not one
   scope function on the stack - most likely background, and kept in full),
   and **background** (it was in the baseline before the harness sent
   anything, or the same head line fired under several candidates, so it is
   taken out of target).
   The in-scope strand is a result in its own right: `run.py` writes those
   reports into `runs/<round>/recheck_bundles.jsonl`, and the next round's
   `run_s1.sh` passes that file to `bundle.py --recheck`, which puts the
   files back on the list with those reports in their S0 fact lines. Whether
   one is a defect is for a person to say.
5. **Verdict.** The verdict of a pair is one of `reported` (a target report
   fired), `not_reproduced`, `unjudged` (the oracle could not be read),
   `crashed` and `blocked`. A lab that becomes unstable (transport failures
   in a row, the server not answering an RPC NULL) stops the pair as
   `blocked`, and a "not reproduced" from an unstable lab is not a
   refutation. "Not measured" is not a verdict - it is the state an oracle
   with no positive-control record leaves behind, written next to the
   verdict.

**Lab background.** `bin/lab_sigs.py` collects the signatures a lab produces
by itself, per image; `bin/lab_carry.py` marks a signature carried over from
the pair before. The ledger subtracts those when it decides whether the lab
reports it too.

**Positive controls.** `bin/labcheck.sh` proves each oracle can fire at all,
on something that definitely leaks or crashes (`bin/leak_slab.sh`,
`bin/leak_kmemleak.sh` with the kernel's own kmemleak sample module built by
`bin/build_kmemleak_test.sh`, `bin/crash_confirm.sh`). The record it writes
is read before an oracle is trusted: with no record, or one whose executor
hash or kernel release no longer matches, the oracle counts as **not
measured** rather than as "nothing found".

**Confirming runs.** `bin/confirm_queue.sh` works through the ledger and
`bin/confirm_pair.sh` re-sends one pair's recorded trigger in four phases,
on a fresh overlay, rebooting between runs:

| phase | what is sent | what it rules out |
|---|---|---|
| no traffic | nothing | the lab producing the signature by itself |
| control | the same harness with only the trigger's field at a normal value | the input not being the cause |
| alone | the harness before the mutation | the harness itself producing it |
| trigger | the variant that reported | that it does not reproduce |

The report stands only if the trigger fires and the other phases stay quiet.
For a pair with no declared control the pre-mutation harness is the control,
and that is recorded rather than used to demote. A declared control can be
asked for afterwards with `2_*/bin/control_ask.py` and the `control` agent.

### After S4

| tool | what it produces |
|---|---|
| `bin/acceptance.py --reported-ledger` | `4_fuzz/reported_ledger.json`: one row per reported pair, read from the stage files only - the basis, the signatures, the control state, the slab caches, and which pairs still need a confirming run |
| `bin/diagnose.py` | `diag/<cand>.json`: why a pair did not reproduce, as a strand (not writable in the harness language / written but did not reach / reached but the timing fell short / the lab facility / outside the profile / none of them) with the premises the machine could and could not check |
| `bin/rederive.py` | sends a record whose path was wrong back to the same hunter once, with the measurement attached; an answer becomes a **new** candidate id and the original stays |
| `run.py write_result()` | `RESULT.md`: the round's funnel, the verdicts, the reported pairs and the strands, generated from the files above |
| `bin/scope_caches.py`, `bin/slab_count.py` | the in-scope slab caches from the kernel source, and the per-cluster recount a slab confirmation needs |

---

## 3 The files, by stage

Paths are relative to the repository root. `0_` is
`0_Pipeline_Preparation`, `1_` `1_LLM_With_Static_Analyzer`, `2_`
`2_LLM_Harness_Seed_Generator`, `3_` `3_LLM_Product_Testing`, `4_`
`4_Targeted_Fuzzing`.

### Round driver and shared tools

| file | role |
|---|---|
| `run.py` | drives one round: the steps, the marks, the lanes, the labs, the budget, `RESULT.md`, freezing |
| `bin/acceptance.py` | the report ledger and the confirming-run queue |
| `bin/diagnose.py` | the strand of why a pair did not reproduce |
| `bin/llm_gate.py` | one LLM gate per round: check, note, halt |
| `bin/tokens.py` | the token ledger, one row per call |
| `bin/rederive.py` | one more hunt call for a record whose path was wrong |
| `bin/scope_caches.py` | the dedicated slab caches the in-scope files create |
| `bin/slab_count.py` | counts a slab confirmation per cluster cache |
| `README.md` | what it is, how to install and run it |
| `ARCHITECTURE.md` | this document |
| `.gitignore`, `.gitattributes` | what is generated (and so not tracked), and LF line endings |

### S0 - map

| file | role |
|---|---|
| `0_/bin/01_config.sh` ... `10_evidence.sh` | the ten steps in order: configure, extract, validate, gcov, surface, verify, coverage, entry totals, async entries, snapshot |
| `0_/bin/surface.py` | builds the map from E1 + E2 + E3 |
| `0_/bin/verify.py` | re-derives the map independently and promotes it |
| `0_/bin/scopelib.py` | the only reader of `scope.json` |
| `0_/bin/kcsan_scope.py` | limits KCSAN instrumentation to the scope (writes markers into the kernel tree, `--revert` undoes them) |
| `0_/bin/build_lab_kernel.sh` | builds a bootable lab kernel plus its modules tarball |
| `0_/bin/lab_evidence.sh` | per-lab facts: the slab caches and the fault-injection list of that kernel |
| `0_/bin/common.sh` | the shared paths and helpers of the S0 scripts |
| `0_/scope.json` | the scope: directories, files, gated directories, exclusions |
| `0_/lab.json` | the lab: topology, guest, export and fixtures, kernels, capabilities, oracle policy, concurrency facts |
| `0_/async_entry.json` | entry points no client can drive, with the criterion and the map hash |
| `0_/surface.jsonl`, `0_/surface_meta.json` | the enclosed map and what it was made from |
| `0_/config/gcov.config` | the kernel configuration the labs are built from |
| `0_/evidence/entry_tables.jsonl`, `entry_tables_excluded.jsonl`, `ops_tables.jsonl` | the declared dispatch tables: program, version, procedure, operation and the function behind it |
| `0_/evidence/pipeline.jsonl` | the declared request pipeline stages |
| `0_/evidence/boundary.jsonl` | the declared authentication and export boundary, with a quote per row |
| `0_/evidence/edges.jsonl` | the call graph |
| `0_/evidence/ql/MANIFEST.json` | the record of the CodeQL run (part of `map_version`) |
| `0_/ql/q_fns.ql`, `q_direct.ql`, `q_indirect.ql`, `q_alias.ql`, `q_stores.ql`, `q_argstores.ql`, `q_paramflow.ql`, `q_postgate.ql`, `q_diag.ql`, `u2_local_only.ql` | the extraction queries |
| `0_/ql/prep.qll` | the shared query library (the scope predicates) |
| `0_/ql/build_graph.py` | joins the query output with the declared tables into the graph |
| `0_/ql/run_extract.sh` | runs the queries and writes the CSVs |
| `0_/ql/qlpack.yml`, `codeql-pack.lock.yml` | the query pack and its pinned dependency |
| `0_/probes/run_e3.sh` | drives the probe sets from the client guest |
| `0_/probes/qa_probes.sh`, `qa_v4ops.sh` | ordinary protocol traffic per version and per operation |
| `0_/probes/pa_probes.py` | pre-authentication traffic (transport, RPC header, auth flavour, client mapping) |
| `0_/probes/raw4.py`, `rpclib.py` | a raw NFSv4 client and the RPC helpers the probes use |
| `0_/probes/remeasure.sh` | repeats one probe set |
| `0_/probes/profile_facts.sh` | what the server is actually configured to do |
| `0_/probes/setup_pynfs.sh` | installs the third-party protocol test suite in the client guest |
| `0_/probes/fxreset.sh`, `grace_wait.sh`, `labssh.sh` | fixture reset, waiting out the grace period, and the ssh helper (all sourced) |
| `0_/vm/run-lab.sh` | up / down / status for a lab, per kernel |
| `0_/vm/run-server.sh`, `run-client.sh` | the two guests of one lab |
| `0_/vm/fixture.sh` | lays down the declared files, modes and xattrs inside the export |
| `0_/vm/freeze-image.sh` | builds a frozen image so a guest boots without installing packages |
| `0_/vm/mkseed.py` | builds the cloud-init seed |
| `0_/vm/server-user-data.yaml`, `client-user-data.yaml` (+ `.frozen.yaml`) | the cloud-init seeds, with the public key as a placeholder |

### S1 - candidates

| file | role |
|---|---|
| `1_/bin/run_s1.sh` | the stage driver: prompts, calls, checks, pool |
| `1_/bin/bundle.py` | writes the triage prompts and assembles the bundles (code, calls, structs, contracts, facts) |
| `1_/bin/run_codex.sh` | thin shim -> `python -m langorch codex` (`langorch/`: LangChain + LangGraph call loop, retries, gate) |
| `1_/bin/run_hunters.sh` | runs the lenses over the bundles |
| `1_/bin/verify.py` | the output checks a machine can decide (triage, bundles, hunt, pool, reuse) |
| `1_/bin/pool.py` | the candidate pool: ingest, the four machine verdicts, fold, export, relocate |
| `1_/bin/cite.py` | compares a quoted line with the file, byte for byte |
| `1_/bin/cfuncs.py` | finds the generic kernel helpers a range calls |
| `1_/bin/contracts.json` | one-line contracts for those helpers (what each does and does not check) |
| `1_/bin/oracle_policy.py` | generates the per-round oracle policy block from `lab.json` |
| `1_/bin/provenance.py` | the builder and tools stamps, and `map_version` |
| `1_/bin/stamp_run.py` | writes the provenance stamp for a run (normally before the calls); `--retro` stamps one that already happened, with a written reason |
| `1_/prompts/triage.md`, `prompts/hunt.md` | the two prompt templates |
| `1_/agents/triage/AGENTS.md` | the triage role: sweep wide, cut bundles |
| `1_/agents/common.md` | the rules every hunter shares: role, citations, oracles, trigger and precondition contract |
| `1_/agents/memory/AGENTS.md`, `lifetime/`, `concurrency/` | the three lenses |
| `1_/agents/relocate/AGENTS.md` | deciding one candidate's location again |
| `1_/schemas/triage.json`, `hunt.json`, `relocate.json` | the output contracts |

### S2 - harness and seeds

| file | role |
|---|---|
| `2_/bin/run_gen.sh` | thin shim -> `python -m langorch gen` (LangChain + LangGraph generation call, preflight, gate) |
| `2_/bin/gen_prompts.py` | writes the per-candidate prompt (record, lab facts, field tables, oracle kinds) |
| `2_/bin/build_harness.py` | assembles the harness from the answer and injects the oracle |
| `2_/bin/seed.py` | the seed values, the role table and the static checks |
| `2_/bin/xdr.py`, `xdr_tables.py`, `nfs4_tables.py`, `rfc_xdr.py` | the wire-format tables and the encoder |
| `2_/bin/gen_tables.sh` | generates the five tables from the `.x` files and the kernel's `xdrgen` |
| `2_/bin/rpclib.py` | the RPC layer the harness runs on |
| `2_/bin/lab.py` | reads `lab.json` for the prompt and the builders |
| `2_/bin/assert_oracle.py`, `probe_oracle.py`, `log_oracle.py`, `inject_oracle.py`, `no_oracle.py` | one module per oracle kind, including the refusal reasons |
| `2_/bin/off_profile.py` | sets aside candidates outside the target profile |
| `2_/bin/control_ask.py` | the control-only call for a reported pair |
| `2_/bin/trim_prompt.py` | shortens a prompt that was cut by a limit |
| `2_/bin/provenance.py` | the S2 builder stamp |
| `2_/bin/build_kernel.sh` | builds a sanitizer kernel (kasan, kcsan, kmsan) from the declaration |
| `2_/bin/preflight_build.sh` | the static check on the first answer before the rest are started |
| `2_/agents/gen/AGENTS.md` | the harness-and-seed role: identities, overlap, oracles, mutation strategy |
| `2_/agents/control/AGENTS.md` | writing one control variant |
| `2_/schemas/gen.json`, `control.json` | the output contracts |
| `2_/xdr/field_roles.json` | the role of every field: who fills it, what it means, what may be shaken |
| `2_/xdr/*.x` | the protocol definitions (third-party IETF text, kept verbatim) |

### S3 - reach

| file | role |
|---|---|
| `3_/bin/gate.sh` | the stage driver and the decision |
| `3_/bin/measure.sh` | isolation, gcov reset, the harness, the deferred wait, collection, isolation |
| `3_/bin/run_harness.py` | sends the harness: identities, connections, overlap, repeat blocks, callbacks, the transcript |
| `3_/bin/gcov_calls.py` | per-function and per-line call counts from the collected gcov |
| `3_/bin/retry_prompt.py` | the feedback prompt that sends a candidate back to S2 |
| `3_/bin/provenance.py` | the runner stamp |

### S4 - fuzzing and judgement

| file | role |
|---|---|
| `4_/bin/fuzz.sh` | the stage driver: variants, baseline, sending, observing, classifying, the verdict |
| `4_/bin/mutate.py` | the variant generator |
| `4_/bin/observe.sh` | attaches and reads the observations for one variant |
| `4_/bin/oracle.py` | classifies the kernel's reports into target, in-scope and out |
| `4_/bin/leak_slab.sh`, `leak_kmemleak.sh` | the two leak runners |
| `4_/bin/crash_confirm.sh` | confirms "the server died" by machine |
| `4_/bin/hang_probe.sh` | watches for a server that stops answering |
| `4_/bin/labcheck.sh` | the lab positive controls, and the record the oracles are trusted against |
| `4_/bin/build_kmemleak_test.sh` | builds the kernel's own kmemleak sample module for the leak control |
| `4_/bin/lab_sigs.py` | the signatures a lab produces by itself, per image |
| `4_/bin/lab_carry.py` | marks a signature carried over from the previous pair |
| `4_/bin/confirm_queue.sh`, `confirm_pair.sh` | the confirming runs and their four phases |
| `4_/bin/provenance.py` | the S4 builder stamp |

---

## 4 The lab

Four kernels, all built from the same `config/gcov.config` with one
instrumentation turned on. Which oracles a kernel carries is declared in
`lab.json`, and `2_/bin/build_kernel.sh` reads that declaration - change the
declaration and that kernel has to be rebuilt.

| kernel | instrumentation | what it is for | oracles it carries |
|---|---|---|---|
| gcov | GCOV_PROFILE_ALL | S0's measured gates and S3's reach measurement | none |
| kasan | KASAN (+ kmemleak, fault injection) | memory errors | sanitizer (KASAN, UBSAN, warnings), leak, inject |
| kcsan | KCSAN | data races | sanitizer (KCSAN, warnings) |
| kmsan | KMSAN | uninitialised memory | sanitizer (KMSAN) |

`lab.json` is the single source for the rest of the lab: the topology (the
server, the in-export and out-of-export addresses, both families), the guest
user and ssh options, the export path, the fixture files with their modes and
xattrs, the authentication flavour and default caller name, how a file
handle is obtained, the per-kernel guests (ports, MACs, memory, trials, the
sanitizer prefixes that route to it, the lab phase), the capabilities (is
there a callback listener, is fault injection available, are different hosts
distinguishable by address), the oracle policy (which kinds this round
collects), and the server concurrency facts a race harness needs.

**Order to bring one up** - the commands are in the README; the dependency
order is the design:

1. the key pair, then the kernel (`0_/bin/01_config.sh`,
   `build_lab_kernel.sh` for gcov, `2_/bin/build_kernel.sh` for the
   sanitizer kernels; KCSAN needs `kcsan_scope.py --apply` first, which
   reads the map, so it cannot run before S0)
2. optionally `vm/freeze-image.sh <kernel>` so the guest boots without
   installing packages
3. `vm/run-lab.sh up <kernel>`
4. `vm/fixture.sh <kernel>` - without the declared fixture every pair stops
   at the fixture check
5. `0_/bin/lab_evidence.sh <kernel>` - that kernel's slab caches and
   fault-injection list, which the oracles compare against
6. `probes/profile_facts.sh <kernel>` for the gcov lab - without it every
   profile decision comes back as "needs checking"
7. `4_/bin/labcheck.sh <kernel> <runner>` - the positive control, without
   which the matching oracle counts as not measured

Each guest is sized in `lab.json`; the labs do not all fit in host memory at
once, which is what `lab_phase` and `run.py`'s memory check are for. A lab
runs on a qcow2 overlay over the frozen image when there is one, thrown
away per pair, so one
pair cannot leave state for the next.

---

## 5 Configuration and reproducibility

**Where configuration lives.** Nothing is hard-coded to an install path:
every script derives its root from its own location. The knobs are the files
above (`scope.json`, `lab.json`, `async_entry.json`, the declared tables,
`config/gcov.config`) and a small set of environment variables - the round
knobs (`SELECT`, `SELECT_ALL`, `AGENTS`, `PAR`, `MAX_RETRY`, `S4_LIMIT`,
`S4_BUDGET_MIN`, `S4_SERIAL`, `HOST_RESERVE_MB`, `ONLY`, `RUNS_DIR`), the
paths (`KERNEL_SRC`, `GCOV_PREFIX`, `LAB_SSH_PUBKEY`, `LAB_KEY`) and the
model settings (`MODEL`, `EFFORT`, `TMO`, `TRIES`). The README lists them
with their defaults.

**Stamps.** Each stage hashes the files that decide its own output and
writes that into every artefact it produces:

| stamp | over what | what it protects |
|---|---|---|
| `map_version` | `scope.json`, `surface.jsonl`, `evidence/edges.jsonl`, `async_entry.json`, `evidence/ql/MANIFEST.json` (raw bytes) | that a record and the map it was written against belong together |
| S1 `builder_id` | the assembler, the prompts, the schemas, the agent files, the contracts | that two rounds' records were asked the same way |
| S2 `builder_id` | the prompt writer, the builders, the encoder, the schema, the agent file | that a harness can be rebuilt from the same answer |
| S3 runner stamp | `measure.sh`, `run_harness.py`, `gcov_calls.py`, `gate.sh` | that a reach measurement is not read as current after the runner changed |
| S4 builder stamp | `fuzz.sh`, `mutate.py`, `oracle.py`, the runners | that a verdict says which code produced it |
| `lab_version` | `lab.json`, with its `_` documentation keys stripped | that a verdict says which lab declaration it was measured under |
| `table_version` | the generated wire-format tables (`out/xdr/*.json`) | that a harness and a verdict say which encoding they used |
| `tools_version` | the tool files of S0 and S1 themselves (the query files, the graph builder, the surface and verify scripts) | that an extraction and a bundle say which analysis code produced them |

**What changes when `map_version` changes.** Change any of its five parts
and every earlier record reads as **stale**: `pool.py`'s `map` verdict stops
trusting the `fact` block, those candidates are re-asked rather than reused,
and `bundle.py stale` offers the affected files again. That is the intended
behaviour, not a fault - it is how a new measurement is kept from being
compared against an old map. A stage stamp works the same way one level
down: a stale S3 runner stamp makes `run.py` measure again instead of
admitting the old reach record, and a stale S4 stamp marks a verdict as
produced by code that is no longer there.

**Reproducibility of a round.** `round.json` holds the selector and the step
marks; `tokens.jsonl` holds every call's usage; each artefact holds its
stamps; `closed.json` holds the hash of every file the round wrote. Given
the same map, the same declarations and the same code, re-running a step
reproduces its files, and when it cannot - because a model answered
differently - the stamps say so rather than hiding it.

**What is deliberately not reproducible.** The model's answers (a new call
can differ), the lab's timing (a race is probabilistic, which is why a
confirming run exists), and the background a live kernel produces (which is
why a baseline is recorded before every pair).
