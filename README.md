# Targeted kernel fuzzing pipeline (S0 - S4)

A five-stage pipeline that takes a kernel source tree and ends with judged
sanitizer reports from a fuzzed network service. Every stage writes its own
artefacts and the next stage reads only those files, so a round can be stopped
and resumed, and every number in a result can be traced back to a file.

The pipeline as shipped targets the in-kernel NFS server (`fs/nfsd`,
`fs/lockd`, `net/sunrpc`) reached over the network from a client guest. The
scope is data, not code: `0_Pipeline_Preparation/scope.json`.

| Stage | What it does | Entry point |
|---|---|---|
| S0 | Builds the attack-surface map: CodeQL extraction of the configured kernel, gcov measurement from live protocol traffic, reachability gates per function | `0_Pipeline_Preparation/bin/01_config.sh` … `10_evidence.sh` |
| S1 | LLM hunters read bundles of mapped functions with static-analysis facts, then a triage pass; survivors become candidate records in a pool | `1_LLM_With_Static_Analyzer/bin/run_s1.sh` |
| S2 | An LLM writes a harness and seeds for each candidate in the lab's protocol language; oracles (assert, kprobe, log, leak) are injected | `2_LLM_Harness_Seed_Generator/bin/run_gen.sh` |
| S3 | Runs each harness against a gcov kernel and gates it on actually reaching the target function | `3_LLM_Product_Testing/bin/gate.sh` |
| S4 | Mutates the admitted seeds against sanitizer kernels, judges reports against controls, and re-runs the surviving reports as confirm runs | `4_Targeted_Fuzzing/bin/fuzz.sh` |

`run.py` drives S1 to S4 as one round. S0 is run by hand, once per kernel
configuration, because it is expensive and its output is reused by every round.

## Prerequisites

* Linux host, `bash` 5.x, `python3` 3.12, `git`, `clang`/`llvm` (the kernel is
  built with clang: CodeQL's parser cannot read gcc's `__seg_gs` percpu code),
  and GNU `time` at `/usr/bin/time` (the extraction records wall time and peak
  RSS per query)
* `qemu-system-x86_64` and `qemu-img`. Two labs with a 7.7 GB server guest need
  about 20 GB of host RAM; per-kernel sizes are in
  `0_Pipeline_Preparation/lab.json`. The cloud-init seed is served over HTTP by
  `run-server.sh`, so no `cloud-localds` is needed
* An Ubuntu cloud image at `0_Pipeline_Preparation/work/vm/resolute-cloudimg.img`
  (the `-amd64.img` QCOW2 release image, renamed), and a directory of pinned
  `.deb` packages at `0_Pipeline_Preparation/work/vm/debs/` for the frozen
  image. The package list is the one `vm/client-user-data.frozen.yaml`
  installs; `apt-get download` them on a matching release
* A kernel source tree. Put it at `0_Pipeline_Preparation/work/src/linux-7.3.1`
  or point `KERNEL_SRC` at it - every stage honours that variable. The shipped
  `scope.json`, declared tables and XDR definitions were written against a
  7.3.x tree; another version needs S0 re-run
* CodeQL CLI 2.27.x, with the query pack pinned in
  `0_Pipeline_Preparation/ql/codeql-pack.lock.yml` (`codeql/cpp-all` 12.4.0),
  installed at `0_Pipeline_Preparation/work/codeql/codeql/codeql`:

  ```sh
  cd 0_Pipeline_Preparation/ql && codeql pack install   # fills the pack cache
  ```

* `codex` CLI on `PATH` and already logged in. Every LLM call goes through it
  (`1_*/bin/run_codex.sh`, `2_*/bin/run_gen.sh`); no API key is read from this
  tree, and nothing in the repository holds a credential or a session
* `pynfs` for the protocol probes, installed into the client guest by
  `0_Pipeline_Preparation/probes/setup_pynfs.sh`
* A python virtualenv at `0_Pipeline_Preparation/work/venv` (the lab scripts
  call `work/venv/bin/python`). The stdlib is enough to run the pipeline
  itself, plus `lark` and `interegular`, which
  `2_LLM_Harness_Seed_Generator/bin/gen_tables.sh` needs to build the
  wire-format tables - a required input, see below:

  ```sh
  python3 -m venv 0_Pipeline_Preparation/work/venv
  0_Pipeline_Preparation/work/venv/bin/pip install lark interegular
  ```

## Wire-format tables (needed once per kernel tree)

`2_LLM_Harness_Seed_Generator/out/xdr/*.json` is what tells S2, S3 and S4 how
to encode a procedure call. It is generated, not stored:

```sh
2_LLM_Harness_Seed_Generator/bin/gen_tables.sh
```

It reads the `.x` files in `2_LLM_Harness_Seed_Generator/xdr/` plus `nlm3.x`
and `nlm4.x` from the kernel tree (`Documentation/sunrpc/xdr/`), and drives the
kernel's own `tools/net/sunrpc/xdrgen`. All five tables - `mount1`, `nfs3`,
`nfs4`, `nfs4_ops`, `nlm` - must exist; `run.py` builds them at the start of S2
if any is missing and stops with that message if it cannot.

## Configuration

Nothing is hard-coded to an install path: scripts derive their root from their
own location. The knobs are files and environment variables.

| Where | What |
|---|---|
| `0_Pipeline_Preparation/scope.json` | the single source of the S0 scope (directories and files of the kernel that are "the surface") |
| `0_Pipeline_Preparation/lab.json` | the lab: guest user and ports, kernels, memory, export layout, fixtures, oracle policy |
| `0_Pipeline_Preparation/async_entry.json` | entry points that cannot be driven from the client, with the reason. S0 regenerates it (`09_async_entry.sh`) |
| `0_Pipeline_Preparation/evidence/*_tables.jsonl`, `pipeline.jsonl`, `boundary.jsonl` | the declared tables: dispatch tables, pipeline stages and the auth/export boundary, written by hand from the kernel source with a quote per row. S0 **inputs**, not output |
| `0_Pipeline_Preparation/config/gcov.config` | the kernel configuration the labs are built from. Also an input: no stage generates it |
| `KERNEL_SRC` | the kernel tree, if not `0_Pipeline_Preparation/work/src/linux-7.3.1` |
| `LAB_SSH_PUBKEY`, `LAB_KEY` | the key baked into the guest seeds and the key the host connects with; see "Building the lab" |
| `GCOV_PREFIX` (or `lab.json: gcov.build_prefix`) | where the gcov kernel's `.gcda` files appear **under debugfs**: the absolute path of the gcov *build output* directory (`01_config.sh gcov`'s `O=`, normally `work/build/gcov`) with the leading `/` removed. `measure.sh` derives it from that directory when both are empty - a wrong value makes coverage read as zero, which S3 can record as "off profile" |
| `SELECT`, `SELECT_ALL`, `AGENTS` | which files S1 looks at (a comma-separated list of **path prefixes**), `SELECT_ALL=1` for the whole S0 scope, and which hunter lenses run - **space**-separated, default `memory lifetime concurrency` |
| `PAR`, `MAX_RETRY`, `S4_LIMIT`, `S4_BUDGET_MIN`, `S4_SERIAL`, `HOST_RESERVE_MB`, `GRACE_WAIT`, `ONLY`, `RUNS_DIR` | round knobs read by `run.py`; `RUNS_DIR` moves the round directory and the ledger follows it |
| `MODEL`, `EFFORT`, `CYBER`, `TMO`, `TRIES` | passed to `codex` by the two LLM runners (`MODEL` has no default - set it, `EFFORT` `medium`/`xhigh` per role). `CYBER` is empty by default - set it only if your codex account needs an access program, and the flag is then passed through |

## Building the lab

The gcov lab is what S0's measured gates and S3 need; the sanitizer labs are
what S4 needs. Build the gcov lab first, run S0, and only then the sanitizer
labs - `kcsan_scope.py` reads `surface.jsonl`, so it cannot run before S0.

```sh
cd 0_Pipeline_Preparation
# 1. the key the host uses to reach the guests, and its public half for cloud-init
ssh-keygen -t ed25519 -N '' -f work/vm/lab_key
export LAB_SSH_PUBKEY=$PWD/work/vm/lab_key.pub
# 2. a plain kernel for extraction, and a gcov kernel for measurement
bin/01_config.sh analysis config/gcov.config plain
bin/01_config.sh gcov     config/gcov.config gcov
bin/build_lab_kernel.sh gcov          # bootable kernel + work/vm/modules-gcov.tar.gz
# 3. (optional) a frozen image, so a guest boots without installing packages.
#    Needs work/vm/resolute-cloudimg.img and work/vm/debs/.  Without it the lab
#    boots from the plain user-data and installs on first boot
vm/freeze-image.sh gcov
# 4. bring the gcov lab up and lay down the declared fixture
vm/run-lab.sh up gcov                 # up | down | status  <kernel|all>
vm/fixture.sh gcov                    # declared files, modes and xattrs
probes/profile_facts.sh gcov          # evidence/profile_facts.json
```

Now run S0 (next section). After it has promoted `surface.jsonl`, build the
sanitizer labs:

```sh
cd 0_Pipeline_Preparation
# 5. KCSAN instruments the whole kernel, so limit the instrumentation to the
#    S0 scope first (--check shows the state, --revert undoes it)
bin/kcsan_scope.py --apply
S2=../2_LLM_Harness_Seed_Generator
$S2/bin/build_kernel.sh kasan         # KASAN + kmemleak + fault injection
$S2/bin/build_kernel.sh kcsan         # KCSAN
$S2/bin/build_kernel.sh kmsan         # KMSAN; the build turns KEXEC_HANDOVER
#   and KFENCE off, because KHO's reserved CMA pageblocks have no KMSAN shadow
#   and the kernel panics ~22 s into boot with them on
#   CONFIG_ONLY=1 stops after olddefconfig, to inspect the .config first
# 6. the gcov lab is not needed again until you re-measure: take it down first.
#    Each server guest is 2.5-6 GB (lab.json), so three labs at once do not fit
#    in 20 GB
vm/run-lab.sh down gcov
# 7. per sanitizer lab: boot it, lay the fixture, record the lab's own facts
for k in kasan kcsan; do
  vm/run-lab.sh up $k
  vm/fixture.sh $k
  bin/lab_evidence.sh $k              # error_inject.$k.txt, slabcaches.$k.txt
done
# 8. the leak positive control's module, then the positive controls themselves
../4_Targeted_Fuzzing/bin/build_kmemleak_test.sh kasan
../4_Targeted_Fuzzing/bin/labcheck.sh kasan all
../4_Targeted_Fuzzing/bin/labcheck.sh kcsan leak_slab
```

`lab.json` puts kmsan in `lab_phase: 2`: `run.py` brings up phase 1 (kasan,
kcsan) with `up all` and leaves phase 2 for a separate pass, because the three
sanitizer labs together do not fit either. Prepare it the same way when you
get to it, after taking the phase-1 labs down:

```sh
cd 0_Pipeline_Preparation
vm/run-lab.sh down all
vm/run-lab.sh up kmsan
vm/fixture.sh kmsan                   # without this, every kmsan pair exits at
                                      # fuzz.sh's fixture --check
bin/lab_evidence.sh kmsan
../4_Targeted_Fuzzing/bin/labcheck.sh kmsan leak_slab
```

Step 6 is not optional in practice, and it is per lab: the oracles look for
`evidence/slabcaches.<kernel>.txt` and `error_inject.<kernel>.txt` for the
kernel they are about to run on, and refuse the candidate when that file is
missing, and say so ("run `bin/labcheck.sh <kernel> <runner>` once in this
lab"). Without `profile_facts.json` every
profile decision comes back as "needs checking".

Which oracles a lab carries is declared in `lab.json`, and `build_kernel.sh`
reads that declaration: the kasan lab is declared with `kmemleak` and
`fault_injection`, so its build turns on `DEBUG_KMEMLEAK` (with the 16000-entry
pool and auto-scan) and `FAULT_INJECTION`/`FAILSLAB`/`FAIL_FUNCTION`. If you
change the declaration, rebuild that kernel.

## The S0 map: two ways to start

The map S1 reads is `0_Pipeline_Preparation/surface.jsonl` - one row per
function of the scope, with the gate in front of it, whether a packet was ever
measured reaching it, and where it sits in the pipeline.

**A map is enclosed**, so a round can start at S1 without running S0 at all.
Four files of S0 output are in the tree, made by this tree's own S0:

| file | size | what reads it |
|---|---|---|
| `0_Pipeline_Preparation/surface.jsonl` | 2.2MB | S1 - S4: the map of 2,780 functions |
| `0_Pipeline_Preparation/surface_meta.json` | 3KB | what the map was made from |
| `0_Pipeline_Preparation/evidence/edges.jsonl` | 14MB | `bundle.py` - the call graph bundles are cut from |
| `0_Pipeline_Preparation/evidence/ql/MANIFEST.json` | 1KB | `provenance.py` - part of `map_version` |

`scope.json` and `async_entry.json` are in the tree already, and
`map_version` - the hash S1 stamps into every record - is taken over
`scope.json`, `surface.jsonl`, `evidence/edges.jsonl`, `async_entry.json` and
`evidence/ql/MANIFEST.json` together. Leave those five as they are and records
from different runs stay comparable; change one and every earlier record reads
as stale, which is the intended behaviour and not a fault.

Two things follow from using the enclosed map as it is. Its coverage columns
are the measurement of **that** lab, so a row saying a function never ran is a
statement about that run, not about your kernel. And its line numbers belong
to the kernel tree S0 ran against - which tree that was is not recorded in the
map - so against another tree they move.

**Or rebuild it**, which is what to do for another kernel, another scope, or a
coverage measurement of your own lab: follow "Running S0" below. S0 needs the
kernel source, a CodeQL database, the gcov lab and a few hours; it replaces
`surface.jsonl` only through `06_verify.sh --promote`, so the enclosed map
stays in place until a run of yours passes verification.

What is **not** enclosed, because it is raw material rather than the map: the
gcov measurement (`evidence/gcov`, a few hundred megabytes), the CodeQL
database and its CSV exports, `evidence/paths.jsonl`, `evidence/reach.jsonl`,
`out_of_scope_reach.jsonl`, and the per-lab evidence (`slabcaches.*`,
`error_inject.*`, `profile_facts.json`) - `lab_evidence.sh` and `labcheck.sh`
make those for the lab you actually run.

## Running S0

S0 reads the CodeQL extraction, the declared tables and the gcov measurements,
and writes `surface.jsonl`. The map is written as `surface.jsonl.new` and only
promoted when the independent verifier passes, so the order below matters: the
QL snapshot and `async_entry.json` must exist before the verify-and-promote
step, and the numbers file must be written once before it can be compared.

```sh
cd 0_Pipeline_Preparation
bin/02_extract.sh analysis        # CodeQL database at work/db/analysis
bin/03_validate.sh analysis       # the database really holds the scope
ql/run_extract.sh q_fns q_direct q_indirect q_alias q_stores q_argstores \
                  q_paramflow q_postgate q_diag        # -> work/ql/out/*.csv
python3 ql/build_graph.py         # CSVs + declared tables -> evidence/*.jsonl
bin/10_evidence.sh snapshot       # freezes the extraction (evidence/ql/MANIFEST.json)

# measured reachability: drive the protocol from the client guest and collect gcov
probes/setup_pynfs.sh             # installs pynfs in the client guest
probes/remeasure.sh               # runs the probe sets, leaves evidence/gcov/*.tar.gz
for t in evidence/gcov/*.tar.gz; do bin/04_gcov.sh "$(basename "$t" .tar.gz)"; done

bin/05_surface.sh                 # E1 + E2 + E3 -> surface.jsonl.new
bin/09_async_entry.sh --out async_entry.json   # entries no client can drive
bin/06_verify.sh --write-numbers  # records the numbers (does not verify)
bin/06_verify.sh --promote        # verifies, then promotes the map
bin/07_coverage.sh                # coverage tables
bin/08_entry_totals.sh
```

`build_graph.py` cross-checks the declared tables against the extraction and
stops if a declared row has no extracted counterpart
(`entry_coverage_unexplained`). With the shipped tables and a fresh database
that can happen for a handful of rows - a function the analysis
configuration does not build, say. Read the rows it prints, and if the reason
holds, re-run it with `BG_ALLOW_FAIL=1`; the cross-check is there so that the
declaration and the extraction cannot drift apart silently.

`06_verify.sh` compares what it computes against `evidence/s0_numbers.md`,
which `--write-numbers` creates; writing and comparing in one run would be an
empty check, so they are separate runs. Nothing in S0 reads a document as
input. `09_async_entry.sh` must be re-run on a new map: the verifier re-runs
its generator and compares, and the shipped `async_entry.json` carries the
hash of the map it was made from.

`probes/` holds the traffic used for the measured gates: `run_e3.sh` drives the
protocol probe sets from the client guest, `remeasure.sh` repeats a set,
`profile_facts.sh` records what the server is actually configured to do.

## Running a round (S1 - S4)

```sh
SELECT=fs/nfsd/nfs3xdr.c,fs/nfsd/nfs3proc.c python3 run.py   # one round
SELECT_ALL=1 python3 run.py                                  # the whole S0 scope
python3 run.py --check                      # closed rounds vs their artefacts
ONLY=<cand-id>,<cand-id> python3 run.py     # re-measure named candidates only
```

`SELECT` is a list of path prefixes, not lens names; the lenses are `AGENTS`.
Running the whole scope is a few thousand `xhigh` hunter calls, which is why
`SELECT` has no default.

`run.py` is restartable: it marks each step in `runs/<round>/round.json` and
skips what is already done, so the same command continues an interrupted round.

Confirm runs and the report ledger are separate, because they are re-run after
fixes:

```sh
python3 bin/acceptance.py --round <round> --reported-ledger
R=runs/<round> bash 4_Targeted_Fuzzing/bin/confirm_queue.sh
R=runs/<round> bash 4_Targeted_Fuzzing/bin/confirm_pair.sh <cand-id> kasan
```

A confirm run re-sends the recorded trigger four ways - no traffic, control,
harness alone, trigger - and the report only stands if the trigger fires and the
other three stay quiet.

### Declared controls

By default a confirm run uses the pre-mutation harness as its control. A
*declared* control - the same call with only the trigger value made normal - is
asked for per pair, against the ledger the previous command wrote:

```sh
S2=2_LLM_Harness_Seed_Generator; R=runs/<round>
LED=$R/4_fuzz/reported_ledger.json
python3 $S2/bin/control_ask.py targets --ledger $LED
python3 $S2/bin/control_ask.py prompts --ledger $LED \
    --mut $R/4_fuzz/mut --gen $R/2_gen --out $R/2_gen/out/control/in
AGENTS_MD=$S2/agents/control/AGENTS.md SCHEMA=$S2/schemas/control.json \
  PREFLIGHT_CMD="python3 $S2/bin/control_ask.py check-one" \
  bash $S2/bin/run_gen.sh $R/2_gen/out/control/in $R/2_gen/out/control
python3 $S2/bin/control_ask.py apply --answers $R/2_gen/out/control \
    --mut $R/4_fuzz/mut --gen $R/2_gen
```

`apply` writes the control into the harness of the mutation that reported, which
is the file the confirm run reads. The answer is checked statically first: the
control must differ from the trigger in bytes and must still encode.

### Relocating a candidate

When a record's cited path turns out to be wrong, the pool can ask the hunter
once more with the measurement attached, and the answer becomes a new candidate
id:

```sh
S1=1_LLM_With_Static_Analyzer; R=runs/<round>
python3 $S1/bin/pool.py --pool $R/1_llm/pool relocate
python3 $S1/bin/pool.py --pool $R/1_llm/pool relocate-prompts --out $R/1_llm/relocate/in
bash $S1/bin/run_codex.sh relocate $R/1_llm/relocate/in $R/1_llm/relocate/out
python3 $S1/bin/pool.py --pool $R/1_llm/pool relocate-apply --answers $R/1_llm/relocate/out
```

`--pool` is a top-level option, so it comes before the subcommand.

### Lab positive controls

An oracle that cannot fire on a known bug is not an oracle, so each lab is
checked against something that definitely leaks or crashes:

```sh
bash 4_Targeted_Fuzzing/bin/labcheck.sh kasan all     # leak_slab + crash_confirm
bash 4_Targeted_Fuzzing/bin/labcheck.sh kcsan leak_slab
```

It writes `4_Targeted_Fuzzing/evidence/<executor>.<kernel>.labcheck.json`, and
the fuzzer reads that file before it trusts the matching oracle: with no such
record - or one whose recorded executor hash or kernel release no longer
matches - the oracle counts as **not measured** rather than as "nothing found",
and the pair is reported as `not measured` instead of `not reproduced`. The harness and
seed it uses are written by `labcheck.sh` itself (a two-key stub); the leak
control needs `build_kmemleak_test.sh` to have built the kernel's own
`samples/kmemleak` module.

### Other operational tools

```sh
# in-scope-only slab caches, from the kernel source (S4 makes this itself; the
# slab oracle counts as unmeasured without it)
python3 bin/scope_caches.py runs/<round>
# did the lab carry a signature over from the pair before it?
python3 4_Targeted_Fuzzing/bin/lab_carry.py runs/<round> [--write]
```

`lab_carry.py --write` records `_carried` next to each lab signature, and the
ledger subtracts those when it decides whether "the lab reports it too".

## Where the output goes

| Path | What |
|---|---|
| `runs/<round>/1_llm/` | hunter and triage answers, the candidate pool, `export/for_s2.jsonl` |
| `runs/<round>/2_gen/` | generation prompts, LLM answers, built harnesses and seeds, parked candidates |
| `runs/<round>/3_test/` | per-candidate measurement, `gate/` decisions, given-up records |
| `runs/<round>/4_fuzz/` | S4 verdicts per pair, mutation records, dmesg and oracle output, `reported_ledger.json` |
| `runs/<round>/diag/` | why a candidate was not reproduced, as a category with the premises the machine checked |
| `runs/<round>/RESULT.md` | the round's own report, generated from the files above |
| `0_Pipeline_Preparation/evidence/`, `surface.jsonl` | S0 output, reused by every round |
| `2_LLM_Harness_Seed_Generator/out/xdr/` | the wire-format tables |
| `4_Targeted_Fuzzing/evidence/` | the labcheck records |

## Notes on this tree

* Comments were removed from the shipped sources; shebang, encoding and
  `#cloud-config` lines stay
* There is no scoring: the pipeline reports what it measured. The ledger
  (`bin/acceptance.py`) groups reports into clusters and picks which pairs
  still need a confirm run
* Self-checks, development tooling and the output of past runs are not part of
  this tree. If you add a self-check of your own, the stage worth covering is
  the judge-and-write half of `fuzz.sh`: it runs after the fuzzing, so a fault
  there loses a pair that was already measured
