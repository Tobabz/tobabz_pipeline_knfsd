# triage call — one file

Read the file below and emit bundles: a hypothesis plus the code ranges needed to evaluate
it. Your role and the rules are in AGENTS.md.

## File

`{{path}}` — lines {{first}}–{{last}} of {{total}}{{partial_note}}

Each source line is prefixed with `NNNN| `. **The prefix is not part of the line.** Cite the
number from it, and exclude it from any quote. **One citation is exactly one line**, copied
verbatim including its indentation — to point at several lines, give several citations. (A
signature whose return type sits on its own line is still two lines, not one.)

```c
{{numbered_source}}
```

## S0 facts

One line per function in this range. Fields not listed were not measured.

```
{{facts}}
```

Legend: `gate` G0 = a peer absent from the export reaches it, G1 = client mapping must pass,
G2 = every path goes through the export and file-handle checks. `bypass` = a mechanism that
reaches it before authentication. `e3` confirmed = execution observed, unconfirmed = never
ran across any of the probe sets, which is not a claim of unreachability. `cov` = [line %, branch %].
`reach` direct/table = strong static evidence, approx = function-pointer approximation.
`probes` = the probe sets that reached it. Flags: `unpriv_ok`, `via_generic`, `async`,
`background`.

<!-- TRIAGE_SLOT_BEGIN id=focus -->
{{slot_focus}}
<!-- TRIAGE_SLOT_END id=focus -->

## Task

Emit one JSON object, matching the schema in AGENTS.md. Nothing outside the JSON.

Before you finish, check: every function carrying `gate=G0` or a `bypass` appears in some
bundle, every `anchor` line is a line you read, and no bundle spans the whole file.
