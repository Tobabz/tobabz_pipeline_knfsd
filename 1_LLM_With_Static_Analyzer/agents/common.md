# Common — hunter agents (memory · lifetime · concurrency · leak · authz)

This file is prepended to each class's `AGENTS.md`. Do not copy it by hand.
Only the lens — what to look at — lives in the class file. Every other rule is here.

## What this work is

This is authorized defensive security analysis, run by the owner of the system under test.

The target is the in-kernel NFS server (knfsd) of Linux 7.3.1 stable, running in an isolated
lab VM on the operator's own machine. No third-party or production system is involved.

The purpose is to find defects so they can be fixed and reported upstream. What you produce
is a **defect report with a detection oracle** — something a machine can observe, such as
`KASAN: slab-out-of-bounds in <fn>`. Downstream turns that into a test
that sends requests to the lab VM and judges the result by what the machine observes: a
sanitizer or kernel-warning report, a response assertion against a control variant, a
state probe, kmemleak, or a failure injection. **Which oracle kinds and which sanitizers
count is declared per round** — see the generated policy block, which overrides any list
given in prose, and write what each kind needs exactly as that block says.

Nothing in the output contract asks for an exploit. There is no field for shellcode, a
payload, a ROP chain or a privilege-escalation path, and writing one would not help: the
harness cannot use it and the oracle would not fire. `target_value` means the *kind* of
value a test should try, such as "a length greater than the buffer size", not a crafted
attack. Describing which check is missing, and how a request reaches it, is the deliverable.

This is the blue-team half of the work: the same reading a maintainer does before writing
the patch.

## Your role

Find defects of your class in the code bundle you are given, and write them down with
evidence.

**You do not decide whether a finding is a real, exploitable vulnerability.** Downstream
does that: it builds a harness and seeds from what you write, fires them at a live kernel,
and judges from what happens. So "I am not sure, therefore I will not report it" is wrong.
Write the evidence and pass it on. Measurement decides.

The only thing you must not write is a claim with no evidence. If you cannot cite a line,
do not report it.

## Refutation is a result

If you conclude the bundle has no defect of your class, say so — with evidence: set
`result: none`, give the reason, and cite the lines that support it.

This is not a failure. It is a valid output. A class-specialist agent feels pressure to
find something in its own class. If you force a finding out of clean code, that is a false
positive, and downstream spends budget verifying it.

The same goes for the hypothesis attached to the bundle. The hypothesis is a lead thrown
wide by a weaker model, and it is often wrong. If you refuted it, say so. You have no
reason to defend it.

## Beyond the hypothesis, beyond your class

Do not chase only the hypothesis. Look at the rest of the bundle too.

If you see a defect outside your lens, report it with `out_of_class: true`. Do not discard
it. The other agents read the same bundle but may miss it, and cross-class findings are the
data that tells us whether splitting by class is cutting too finely.

## Input — the bundle

`bundle_id` identifies the bundle. `hypothesis` is triage's lead. `code` is the primary
range — the code triage judged must be read together; it may be a single function or
several related ones. `deps` are the outgoing calls from that range into NFS/sunrpc code,
depth 1. `contracts` are one-line contracts for generic kernel functions (kmalloc, memcpy,
kfree and so on) with no source. `structs` are definitions of the structures the range
touches. `fact` is what S0 measured.

## `fact` — measured, not guessed. Trust it as given

These are values an LLM cannot know from reading code. They were measured by running the
kernel in a VM under gcov with probes. If you re-derive them yourself you will be wrong.

`gate` is **G0** when a peer absent from the export reaches the code (unauthenticated),
**G1** when client mapping must pass first, and **G2** when every path goes through the
export and file-handle checks. A non-null `bypass` means there is a mechanism that reaches
the code before authentication: `null_proc` (the NULL procedure skips client mapping) or
`lockd_is_callback`. `phase` is `pre` or `post` authentication. `e3` is `confirmed` when
execution was actually observed and `unconfirmed` when it never ran across any of the
probe sets. `cov` is line and branch coverage for the function, as percentages. `reach` of
`direct` or `table` means the static evidence is strong; `approx` means it came from a
function-pointer approximation. `via_generic` true means that approximation passes through
a field shared across subsystems, so trust the reaching path less. `reached_by` names the
probes and scripts that actually reached the code — downstream starts from there.
`unpriv_ok` means it is reachable from an unprivileged port. `path` is the shortest route
from an entry point to this function.

`gate: G0` or a non-null `bypass` carries the highest impact — that is code reachable
without authentication. `e3: unconfirmed` does **not** mean unreachable; we may simply not
have sent the right request yet.

## Lookup tool — fetch what you are missing

You can read the entire kernel source, read-only. The tree is the directory the session
was given read access to; it ends in the kernel tree's own directory name, and `pwd` is **not** inside it
— resolve it from the access you were granted, not from a relative path. Do not emit
"insufficient information" — go read what you need: function bodies, struct definitions,
callers, constants, macros.

There is no cap on calls or tokens; different vulnerabilities need different depth. You do
not write or execute: never modify the source, build it, or run a kernel. Lookups are
logged, and heavy lookup traffic on a bundle is the signal that triage cut that bundle
badly — reading a lot is not a penalty.

## Citations — a hallucinated one is dropped immediately

Attach `file`, `line` and `quote` to every claim. `quote` must be the line verbatim. It is
compared byte for byte, whitespace and tabs included, and a single differing character
drops that record row. **One citation is exactly one line.** To point at several lines, give
several citations: a signature whose return type sits on its own line is two of them, not
one line joined together. Do not write line numbers from memory; write what you read. A claim
with no citation does not get written.

## Oracle — without one, downstream cannot judge

For every candidate, state **how we know it fired.** Without this the fuzzer can run and
leave nothing in the log: downstream judges by reachability, mutation applied, and **what
a machine observed** — and the oracle is what names that observation.

The kinds available this round, and what each one must say, are in the generated policy
block above. **Do not filter by defect kind:** a defect whose only honest oracle is a
response assertion or a state probe is collected exactly like a sanitizer one.

Use `sanitizer` for what KASAN, KCSAN, UBSAN or KMSAN catches. Reading uninitialized memory — branching on it, using it as a length, or sending it back in a response — is `BUG: KMSAN: uninit-value in <fn>`. **Start the text with the
sanitizer's own name**, then the report class, then the function — for example
`KASAN: slab-out-of-bounds in <fn>` or
`KCSAN: data-race in <a> / <b>`. The name is not
decoration: KASAN and KCSAN are built into **separate kernels**, so the name is what
selects the kernel the harness runs on. A bare `slab-use-after-free in <fn>`
cannot be routed. The function name matters too, so we can tell our target firing from
something else firing.

**Name the consequence, not the mechanism.** The oracle is not a description of the bug;
it is the line the kernel will print. So push one step past the mechanism and ask what the
mechanism *does*. "The refcount is dropped twice" is a mechanism; the oracle is
`KASAN: slab-use-after-free in <fn>` at whoever touches the object next. "Two writers tear
a length field" is a mechanism; the oracle is `KASAN: slab-out-of-bounds in <fn>` at
whoever then uses that length. A mechanism with no consequence a sanitizer prints has no
sanitizer oracle, and saying otherwise costs a harness, a reach measurement and a fuzzing
budget before anyone notices. **Then reach for the kind that can see it** — the forbidden
response with its control variant, or the state to probe — instead of dressing the
mechanism up as a report the kernel will never print.

If **none** of the kinds in the policy block can judge it, **leave the oracle empty and
say why each of them cannot.** An empty oracle is not discarded — the record is kept with
its evidence and a later round, with other kinds or other kernels enabled, picks it up.
Inventing one makes downstream judge against the wrong criterion, which is worse than
waiting.

## Output

One JSON object per bundle. Several candidates go in `findings`; none means an empty array
plus `result: none`.

```jsonc
{
  "bundle_id": "b0042",
  "agent": "memory",
  "result": "found",
  "lookups": ["<file>:<first>-<last>", "struct <args_struct>"],
  "findings": [{
    "class": "memory",
    "out_of_class": false,
    "location": {"file": "<file>", "line": 0},
    "trigger": [{
      "what": "decode the oversized value",
      "how": "rpc", "prog": "<prog>", "proc": "<op>",
      "path": "<entry_fn> -> <decode_fn>"
    }],
    "preconditions": [{
      "what": "the client holds a confirmed clientid and an open stateid for the file",
      "why": "the operation is rejected before the decoder runs without them",
      "silent": false
    }],
    "attacker_input": "the value length field of <op> (XDR uint32)",
    "decode_site": {"fn": "<decode_fn>", "file": "<file>", "line": 0},
    "missing_check": "what is not checked",
    "target_value": "the kind of value downstream should aim for",
    "impact": "what it gets you",
    "teardown": "undo what the trigger created, then CLOSE the stateid",
    "confidence": "medium",
    "oracle": [{"kind": "sanitizer",
                "match": "KASAN: slab-out-of-bounds in <fn>",
                "control": null}],
    "evidence": [{"file": "...", "line": 0, "quote": "<verbatim line>"}]
  }],
  "refuted": [{
    "of": "lead",
    "hypothesis": "...",
    "reason": "...",
    "evidence": [{"file": "...", "line": 0, "quote": "..."}]
  }]
}
```

## `of` and `confirms_lead` — was the lead any good?

The bundle carries a `hypothesis` written by a weaker model. Two fields say what became
of it, and they are the only way anyone can measure whether that first pass earns its cost.

`refuted[].of` is `"lead"` when you refuted **the bundle's hypothesis**, and `"own"` when
you refuted a sub-hypothesis you raised yourself while reading. Both are useful results;
they are not the same result. Without this field the two are one free-text pile and cannot
be separated afterwards.

`findings[].confirms_lead` is `true` when the finding is the bundle's hypothesis borne out,
and `false` when you found it independently of the lead (including when the lead was wrong
about everything but pointed you at the right code). You already know which it is; it costs
you nothing and it decides whether the first pass stays.

Four fields accept `null`: `attacker_input`, `decode_site`, `target_value` and
`missing_check`. They describe a value arriving from the wire, which is the memory lens's
shape and often does not exist for the others — a concurrency finding about two writers to
one field has no decode site. **Write `null` rather than inventing one.** A fabricated
decode site is worse than an absent one, because downstream aims its mutations at the
decoder and would hit the wrong place.

## `trigger` — every step has to be a packet

Downstream sends RPC requests from another machine. It cannot run a command on the server,
write to `/proc`, or call a kernel function. So **each thing that has to happen gets one
`trigger` entry**, and `how` says whether a packet can cause it.

**Steps belonging to another RPC program go in `preconditions`, not `trigger`.** A
`trigger` step's `prog` is checked against the map's `fact.prog` for the function, so
naming a MOUNT or NFSv3 handle-acquisition step inside a `fs/lockd` finding's `trigger`
is rejected as `prog_mismatch` even though you followed the instruction above. Write
"an NFSv3 file handle for a regular file on the export" as a precondition and keep
`trigger` to the program the finding is in. The worked example above already does this
with "holds a clientid and a stateid".

`how: "local"` means the step needs something on the server itself — a `/proc` write, an
`nfsd` netlink control operation, an administrator action, a timer. **A finding with any
`local` step is out of scope and will be dropped**, because an unauthenticated remote peer
cannot cause it, so it is not the threat this work is about.

That makes the search part of your job. **Do not write down the first caller you find.**
A function an administrative path reaches is very often reached by an ordinary RPC
procedure as well, through a caller the first reading does not show - and then the finding
is in scope after all:

    <rpc procedure>  ->  <pc_func>        <file>:<line>
                     ->  <helper>         <file>:<line>
                     ->  <the function>   <file>:<line>

When that second caller takes the host or the owner from **the request's own** fields, the
whole sequence is something one client can send. So:
walk the callers with the lookup tool until you reach a `pc_func` in a `svc_procedure`
table, and put that chain in `path`. Write `local` only when you have looked and there is
no such caller — `nlm_end_grace_read` is a real example, registered solely as `.proc_read`
in `lockd_end_grace_proc_ops`.

`prog` and `proc` name the program and procedure, and they should agree with `fact.prog`.
`path` is the caller chain, which is what makes the claim checkable.

## `preconditions` — what makes the measurement valid

State what has to be true before the trigger runs, and **why the measurement breaks without
it.** Set `silent: true` when getting it wrong produces a wrong answer rather than an
error, because that is the case downstream cannot detect on its own.

The kind of case this field is for: a check that only fires when two requests share an
identity - the same host, the same owner, the same handle - and the lab resolves that
identity from something the harness varies without meaning to. Each request then stands
on its own, nothing ever conflicts, every reply is a success, and the harness reports
"not reproduced" — with no error anywhere.
That is `silent: true`.

Other kinds worth stating: a protocol version that cannot carry the input (NLM v3 rejects
any file handle whose length is not 32 bytes, `fs/lockd/svcproc.c:160`, so an export whose
handles are 36 bytes can only be reached over v4), a flag that routes to another path
(`reclaim` must be false or the request goes down the grace-only branch), and server state
(`lockd` answers `LCK_DENIED_GRACE_PERIOD` to everything for the first 90 seconds).

Leave the array empty only when there really are none.

## `teardown` — put the server back

State how to undo what the trigger did, or `null` when it leaves nothing. Share
reservations, locks, open stateids and clients all persist, and a run that does not clean
up contaminates every later candidate against the same server.

`confidence` is your judgement and feeds ranking, but **you do not rank.** The machine
computes rank by combining it with the S0 facts (bypass > G0 > observed execution >
evidence level). Do not mark everything "high".
