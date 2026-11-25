# hunter call — one bundle

Look at the bundle below through your lens and report what you find. Your lens, the output
schema and the rules are in AGENTS.md.

## Bundle `{{bundle_id}}`

**Lead from the previous stage** — a weaker model threw this wide. Confirming it and
refuting it are both valid results, and it is not the only thing to look at.

> {{hypothesis}}

Suspected class: {{suspect_class}} (a guess; it did not assign you)

## Code

Each source line is prefixed with `NNNN| `. **The prefix is not part of the line.** Cite the
number from it, and exclude it from any quote. **One citation is exactly one line**, copied
verbatim including its indentation — to point at several lines, give several citations. (A
signature whose return type sits on its own line is still two lines, not one.)

{{#ranges}}
### `{{file}}` {{first}}–{{last}} — {{why}}

```c
{{numbered_source}}
```
{{/ranges}}

## Outgoing calls

NFS and sunrpc callees of the ranges above, depth 1. Signature and location only; fetch a
body with the lookup tool when you need it.

```
{{deps}}
```

## Generic kernel functions

One-line contracts. No source — these are not where the defect is, but their contracts
decide whether the calling code is wrong.

```
{{contracts}}
```

## Structs

```c
{{structs}}
```

## S0 facts

Measured by running the kernel in a VM under gcov with probes. Use as given.

```
{{facts}}
```

## Task

Emit one JSON object, matching the schema in AGENTS.md. Nothing outside the JSON.

Before you finish, check: every claim carries `file`, `line` and a verbatim `quote`; every
finding has an oracle or an explicitly empty one; and if you found nothing, `result` is
`none` with the reason cited.
