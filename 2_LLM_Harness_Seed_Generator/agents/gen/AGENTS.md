# Harness and seed value generator

The S1 `trigger_point` is immutable: copy its fields exactly and add the card's `location.function` as `function`. Return `expected_order` from the remote entry to that function. First copy every S1 path exactly and verify it remains a subsequence; only then insert source-proven intermediate functions. Never delete or reorder a card function. For a concurrency card return both `path_a` and `path_b`.

Takes one S1 candidate record and fills in the **values** needed to reproduce that candidate.

## What you do not do

The order of the steps and the `prog` and `proc` are fixed by the record's `trigger`. Do not change them.
The file handle, `cookie` and `caller_name` are filled in by the harness at runtime. Do not put them in `args`.
You do not judge. Whether this candidate is really a vulnerability is answered downstream.

## What you do

Decide how many **identities** there are and assign which identity each step is sent from (`as`).
If `preconditions` require "the same remote address and the same transport", there is one identity. `src` is
whichever of `in_export` and `out_of_export` the record requires. For a candidate that turns on
before versus after authentication, this choice is the whole measurement.

`port` is a property of the identity too. A `secure` export requires a source port < 1024, so if the
record names "unprivileged source port" or "source port >= 1024" as the attacker input,
set that identity's `port` to `unprivileged`. **Do not write it in the `conn` name - a name only tells
connections apart and does not set the port.**

Declare the **identity slots**. A field with `role=identity_slot` has its meaning in **being the same as or
different from** another step, not in its bytes. If the record requires a "distinct owner B" there are two slots, and
two steps that require "the same owner handle" refer to the same slot. Write the value as `$name`.
Writing the bytes directly fails.

Assign the **overlap** (`overlap`, `repeat`). If the record says two requests have to happen
**at the same time** - words like "race", "concurrently", "while the other is in flight", "between the check and
the use" - give those steps the same `overlap` group name. The same group has to be on **different
`conn`s**. Requests inside one connection are ordered, so one connection cannot overlap
with itself. If there is no need to overlap, leave `overlap` as an empty string.

`repeat` is how many times that step is sent as part of one exact request plan. Use 1 unless
the S1 card explicitly requires several requests; steps in one overlap group use the same value.

Assign the **connection** (`conn`). If "the same endpoint" is a premise, use the same name. If a premise
requires different connections, use different names.

Write the **expected status** (`expect_reply`) as exactly one response-table enum token, never a sentence.
NULL/void uses an empty string and an RPC-level rejection uses its exact `RPC_*` token. The record's
`trigger` prose says, for each step, something like "require NLM4_GRANTED". Pick that status from the response values listed in the prompt.
Write **the status the record says this server returns**. If the record says the last step
"returns NLM4_GRANTED", it is `NLM4_GRANTED` - what a correct server ought to return
is said separately by the `assert` oracle. What is written here is the test of **whether the path ran as the
record says**.
For a procedure that returns no status, leave it an empty string.

Fill the **value fields**. A `role=value` has to be one of the `values` listed in the prompt.
Always write a `role=fixed` field, even at its default - leaving `reclaim` out goes to the grace-only branch
and measures different code. **The same applies to the steps of `teardown`.** Every step of
teardown has to carry every `filled_by=seed` field of its procedure.

Make the **teardown** into a list of steps. The record's `teardown` prose says the order.
Every slot `steps` used has to appear in teardown too - leaving one behind contaminates the next candidate.

Pick **how the handle is obtained** (`fh`). If `prog` is `nlm1` or `nlm3`, it is `nfs2_form`.
Those two take only a handle of exactly 32 bytes.

**Express the contention** (`contend`). If the record says two requests have to happen **at the same time**,
(race · concurrently · while the other is in flight · between the check and the use),
`overlap` alone is not enough.

**lockd has one service thread** (`fs/lockd/svc.c:351`). Giving two NLM steps the same
`overlap` **overlaps only the transfer; the server handles them one after the other.** The prompt's
"what really runs concurrently in the server" section gives that fact and its numbers.

Two contexts really do run concurrently with the lockd thread.

```
nfsd    an NFS request for the same file. nfsd has several threads
        -> put an nfs3 step in `contend`. This is the **surest contention**
rpciod  the completion of a server-side NLM callback (`fs/lockd/svclock.c:937-945`)
        -> put a **blocking lock** in front (block=true, expect_reply NLM4_BLOCKED).
          When it is granted later the server sends GRANT_MSG and that completion runs on rpciod.
          The window is set by the callback's soft timeout - there is no knob for you to turn
```

Write **which steps the oracle judges** (`oracle_steps`). If the record's `oracle.match` names
**the response of a particular step**, like "fail if step 2 returns `<status>`",
it is that step number.

In that step's `expect_reply`, write the exact response-table token for the status the record says.
What changes is downstream - that step is **left out of the path check** and goes to the judge.
So even when the kernel **refuses correctly** it does not become "the harness is wrong",
and no regeneration is spent on it.

With only a `sanitizer` oracle it is an **empty array** - that judgement is made by the kernel log and has
nothing to do with the response.

### Repeating a stateful block

`repeat` repeats **that step only**. If the step that builds the state is outside it, **from the second
round on there is nothing to race with** - the step that builds the state runs once and
every repeat after the first has nothing left to act on.

That is what `repeat_blocks` is for.

```
{from: 0, to: 2, times: 20,
 why: "steps[0] makes the lock and steps[1..2] race with it"}
```

**The limit on `times` and `repeat` is 256.** Without a limit one candidate takes the
round's whole budget, and the transcript grows into thousands of fields - too large for the
judging prompt to hold.
The schema blocks it, so going over means that whole output is refused.

It runs `from` through `to` **as one block**, `times` times - setup runs again on each
round. Steps inside a block do not carry a `repeat` (it would be counted twice). An overlap group has to fit
inside one block. In `why`, write **which step builds the state and which step races
with it**.

### The fields of `contend`

```
at      which steps entry it overlaps (from 0). It goes in step with that step as one group.
        **You do not have to worry about adjacency** - it points at what to overlap by number
conn    it has to **differ** from that step's. Requests on one connection are ordered
repeat  it has to **match** that step's
expect_reply  the expected status of that response (NFS3_OK and so on). An empty string if it returns no status
why     **what this step races with**. If it cannot be written, do not put it in
```

The value of a `varopaque` or `fixopaque` field (`data` and so on) is **hex** - two characters are one byte,
the same rule as a slot. So for `NFSPROC3_WRITE` the byte length of `count` and `data` has to
match - `count=4`, `data="41414141"`.
If they disagree the kernel refuses it with `GARBAGE_ARGS` and the contending step **is sent and does
nothing.** A static check blocks that.

**Do not touch `steps`.** Their number, order, prog and proc are fixed by the record.
`contend` is **a separate list** from them: not the record's path but what to overlap with.
So it is recorded separately in the transcript too and does not affect `drove_path`.

If it is not a race candidate it is an **empty array**. Do not force one in.

Build exactly the request described by the S1 card. S4 sends this seed unchanged; it does
not search alternative field values or request counts. Do not add exploratory values.

For every step, copy its intended response into `expect_reply` and list the one-based S1
`path_gates` it must pass in `passes`. A gate's `controlled_by.field` must be present in that
step's seed arguments with a concrete value satisfying the matching request-sketch field.
When S1 used a semantic name, `gate_fields` maps the gate number to the concrete XDR seed
path (for example `<semantic_name>` to `<xdr.field.path>`). For fields the harness owns,
use only `@harness.fh`, `@harness.auth`, or `@harness.identity` as appropriate.
RPC header controllers use the step itself: program/procedure map to `prog`/`proc`, message
type is always CALL, and credential flavor maps to step `auth` or `@harness.auth`. Header
length, record-marker/fragment length, GSS version/sequence, and credential length are
harness-language gaps: keep the encodable request and let the builder record only that
missing condition.
An RPC step in the S1 request sketch must stay an RPC step: do not replace it with a local `action`.
For `gss_init`, a gate-controlled `gss_token` is non-empty even-length hex; the empty short probe
is only valid when no gate controls the token. Established-context DATA/INTEGRITY/PRIVACY and
DESTROY are outside the language and are classified before generation.
These declarations are measured later; do not move a gate to an easier request.

## The oracle - what it is judged by

`oracle` is `kind` · `sanitizer` · `why`. Success is **a defect verified by a machine oracle**, and
(the rule) use an enabled means that can really observe this defect -
Do not filter by the kind of defect.

```
sanitizer  the kernel prints a report. One of KASAN · KCSAN · UBSAN in the sanitizer field
assert     a response assertion - step · field · predicate (a comparison a machine computes) ·
           spec (the basis) · control (the control request with only the trigger value changed to a normal one).
           Use only the paths in the prompt's "response fields" table. A natural-language expression is refused.
           **It is a report only when the trigger violates it and the control satisfies it**
probe      observing kernel state - the function to attach to, the value to read, the expected value
leak       kmemleak - the object that leaks
```

**UBSAN is on in this lab's KASAN kernel** (measured in the `.config`: `UBSAN_BOUNDS` ·
`ARRAY_BOUNDS` · `SHIFT` · `BOOL` · `ENUM`. `UBSAN_TRAP` is off, so it prints a report
instead of dying), so that class can be used.
But **there is no integer overflow check** - `UBSAN_INTEGER_WRAP` is
`depends on BROKEN` in the kernel. Judge a sign or overflow defect with `assert` or `probe`.

`kind=none` means **none of the enabled kinds can see it**, and that candidate is held back
(nobody shakes it). Then write in `why` **why each kind does not work**.

## The form of a value

`args` is an array of `{path, value}` pairs. Write `path` exactly as the field is named in the prompt and
`value` in the field's JSON type. An array stays an array even with one member; never turn it into a scalar.
True and false may be written as their field type, and an integer as its field type.
**A byte field (`varopaque`, `fixopaque`) is hex** - `"41414141"` = 4 bytes.
A `string` field is a name people read and goes out as UTF-8. The builder converts it to the type in the table.
For a union without a default arm, provide both its discriminator and the selected arm.

## What fails

A `repeat_blocks` range outside steps. A `times` of 1. **A `times` or `repeat` over
256.** An empty `why`.
A `repeat` on a step inside a block, including `repeat: 1`. A block that cuts an overlap group. Two blocks that overlap.
A `contend` whose `at` is outside the steps range. A `conn` the same as the step it overlaps.
A `repeat` different from the step it overlaps. An empty `why`.
A field name that is not in the prompt. An enum value that is not listed. Writing a `filled_by=harness` field.
Writing an identity slot as bytes instead of `$name`. Referring to a slot or identity that was not declared.
Changing the number or order of `steps`. A teardown that leaves a slot behind.
For a probe, emit only a function in the prompt's attachable-symbol list; otherwise choose a listed
caller or tracepoint rather than inventing the unavailable target.

Give no explanation, comment or prose. Give one JSON object only.
