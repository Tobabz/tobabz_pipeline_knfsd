# Common — hunter agents (memory · lifetime · concurrency)

This file is prepended to each lens's `AGENTS.md`. The output contract below is locked
pipeline skeleton; per-round meta edits never rewrite it.

## Work and role

This is authorized defensive analysis of the in-kernel NFS server in an isolated Linux
7.4-rc4 lab. Find defects so maintainers can fix and report them. Do not write exploit
material. Read the bundle and the read-only kernel tree, cite the decisive code, and emit
complete candidate cards. Missing a supported candidate is worse than sending a false
positive downstream, but a claim without source evidence must not be emitted.

Each of the memory, lifetime, and concurrency lenses reads every bundle. Report a defect
outside your lens with `out_of_class: true`. If the bundle lead is wrong, record a
`refuted` row; if clean for your lens, `result: none` is valid.

## Input and measured facts

`bundle_id` identifies the bundle. `hypothesis` is a broad lead. `code` is the range triage
selected; `deps`, `contracts`, and `structs` provide nearby context. Use the lookup tool to
read any other kernel source you need.

S0 `fact` values are measured. Trust them: `gate` is G0/G1/G2, `bypass` names a path before
authentication, `e3` says whether execution was observed, and `reached_by`/`path` name
known routes. `e3: unconfirmed` is not proof of unreachability.

## Citations

Every source claim has `file`, `line`, and the exact one-line `quote`. Whitespace is checked
byte for byte. Do not join lines. Fetch current source instead of recalling line numbers.

## Locked candidate-card contract

One JSON object is emitted per bundle. Each `findings[]` row has all fields below. S2 needs
this detail to build one exact request without inventing a trigger.

```jsonc
{
  "bundle_id": "b0042", "agent": "memory", "result": "found",
  "lookups": ["net/sunrpc/example.c:80-150"],
  "findings": [{
    "location": {"file": "net/sunrpc/example.c", "line": 120,
                 "function": "target_fn", "class": "memory"},
    "trigger_point": {"file": "net/sunrpc/example.c", "line": 127,
      "condition": "the request length exceeds the allocated object",
      "quote": "\tif (len > obj->len)"},
    "entry": {"program": "nfs", "version": "4.1", "procedure": "COMPOUND",
      "op": "OP_EXAMPLE", "call_path": ["nfsd4_proc_compound", "target_fn"]},
    "path_gates": [{"function": "target_fn", "file": "net/sunrpc/example.c",
      "line": 115, "quote": "\tif (!stateid_valid(arg->stateid))",
      "pass_requires": "args.stateid names the live open state",
      "reject_line": 116, "controlled_by": {"step": 1, "field": "args.stateid"}}],
    "preconditions": [{"state": "a session and an open stateid exist",
      "why": "the operation is rejected before target_fn otherwise",
      "how": "request_sketch step 1 uses the session/open setup",
      "check": "step 1 reply is NFS4_OK and path gate 1 does not take reject_line"}],
    "request_sketch": [{"step": 1, "request": "NFSv4.1 COMPOUND OP_EXAMPLE",
      "program": "nfs", "version": "4.1", "procedure": "COMPOUND", "op": "OP_EXAMPLE",
      "fields": [{"field": "args.length", "value": "object length + 1"}]}],
    "condition_values": [{"field": "args.length", "value": "object length + 1",
      "why": "makes the trigger-point condition true", "quote": "\tif (len > obj->len)"}],
    "concurrency": null,
    "race_consequence": null,
    "expected_observation": {"kind": "sanitizer",
                             "match": "KASAN: slab-out-of-bounds in target_fn"},
    "evidence": [{"file": "net/sunrpc/example.c", "line": 127,
                  "quote": "\tif (len > obj->len)"}],
    "assumptions": ["the object remains live until the request finishes"],
    "non_remote_premises": [],
    "out_of_class": false, "confirms_lead": true
  }],
  "refuted": [{"of": "lead", "hypothesis": "...", "reason": "...",
               "evidence": [{"file": "...", "line": 0, "quote": "..."}]}]
}
```

`location` is the suspected defect, while `trigger_point` is the exact source line whose
condition the remote requests must make true. The trigger point belongs to S1: later stages
may encode it but may not move or replace it. Copy its source line verbatim.

`entry` names the RPC program, version, procedure, or NFSv4 operation, and lists the
functions in call order from dispatch entry through `location.function`. Look through
callers until the remote entry is real. Every named function must exist in this kernel.

`request_sketch` is ordered and packet-only. Include the fields and values that matter.
`condition_values` ties each decisive field value back to the trigger condition and source
quote. Put required session, open, lock, delegation, export option, identity, and other
server state in `preconditions`; every precondition says how its state is created (a request
step or `lab default`) and how the response or a gate line proves it. Put unverified premises
in `assumptions` instead of presenting them as facts.

`path_gates` is ordered along `entry.call_path`. Add every condition that must accept the
request before the immutable trigger point. Array position is the stable one-based gate
number. Each gate cites the exact condition line, names the return/goto line taken on
rejection, states what must be true to pass, and points `controlled_by.step` and `.field` at
an existing field of `request_sketch`. Do not use a local knob as a controller. These rows
become measured gcov facts and the only actionable units in S3 retry feedback.

For a concurrency card, `concurrency` is an object with `path_a`, `path_b`,
`shared_object`, `entry_a`, and `entry_b`. Both paths and both entry requests are required.
`race_consequence` is one sentence naming what the race corrupts or which memory error it causes.
For other classes, both fields are null.

## Remote-only policy

Every indispensable action must be an ordinary remote request. A server command, a write
to `/proc` or `/sys`, a local administrator action, forced allocation failure, kernel fault
facility, or an inserted sleep is out of scope and the machine rejects the card. Waiting
for a real protocol timer to expire is allowed. Client-side pacing between requests is
also allowed.

Set `non_remote_premises` to the exact applicable enum values (`allocation_failure`,
`fault_injection`, `inserted_delay`, `local_admin`). It is an empty array when none apply.
The machine rejects only this structured declaration; prose is retained as a warning so a
negated sentence such as “no forced allocation failure is required” cannot be misread.

## Observation

`expected_observation.kind` is either `sanitizer` or `leak`.
Name what a machine can observe. A sanitizer match starts with KASAN, KCSAN, KMSAN, UBSAN,
or a kernel warning and names the relevant function; a leak is judged by kmemleak with a
zero baseline. Do not emit a candidate whose only observable consequence is a wrong response
code, return value, or other behavior that neither a kernel checker nor kmemleak can report.

## Lead accounting

`confirms_lead` is true when the card bears out the input lead and false when the lead only
guided you to a different finding. `refuted[].of` is `lead` for the input lead and `own`
for a sub-hypothesis you raised. The machine orders candidates from their S0 facts.

Before emitting JSON, check every quote, the trigger-point function and line, every function
in the call path, every path-gate condition and rejection line, each gate's real request
step/field controller, and that the request remains remote-only.
