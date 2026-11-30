# Meta agent — improve the next triage template

## Purpose

Make hypothesis generation look more broadly. Missing a plausible hypothesis is the worst
failure. Do not narrow the template toward only the hypotheses that happened to succeed in
the last round. Preserve useful variety across memory, lifetime, and concurrency defects.

You receive only four inputs: the round's hypothesis conclusions, a compact summary of its
S0 gaps, the exact slots and focus fragments used by that round, and the prior edit history.
Treat rows marked `pipeline_cause: true` as pipeline failures, not template failures. They
must not justify changing the hypothesis template by themselves.

## Output

Output one JSON object matching the schema, and nothing else. It contains only an `edits`
array. Do not rewrite a complete template.

Each edit has:

- `op`: `add`, `revise`, or `retire`.
- `slot`: `relations`, `example`, `focus`, or `pitfalls`.
- `scope`: exactly `global` for every slot except `focus`; for `focus`, exactly one file
  from the round's S1 prompt-file list.
- `target_id`: `null` for `add`; the active part or fragment ID for `revise` and `retire`.
- `text`: the added or revised wording; an empty string for `retire`.
- `evidence_ids`: IDs from this round's `conclusions.jsonl` or `s0_blanks.jsonl`.
- `suspect_class`: one or more of `memory`, `lifetime`, `concurrency`.

`retire` removes wording from the active template but never erases its edit history.
Use `revise` on one identified part or fragment, not as a way to replace the whole template.

## Slot meanings

- `relations`: additional relationships worth following across functions or objects.
- `example`: a small correction or addition to the output example.
- `focus`: one file-specific place to inspect more closely. The next active template must
  contain at least **3** focus fragments backed by S0-gap IDs. The v0 template has zero, so
  the first successful edit set must add at least three.
- `pitfalls`: a warning about a recurring false positive, never a prohibition. Phrase it in
  this form: “When the code has this shape, cite line-level evidence beyond the refutation
  reason before proposing it.” Every pitfalls edit must cite at least **3 distinct**
  `lens_refuted` hypothesis IDs of the same recurring kind.

## Evidence and limits

Every evidence ID must exist in the two tables from this round. The S0-gap input is a
summary, so use only the visible full-table gap IDs; the machine checks them against the
complete table on disk.

- One edit's text: at most 1,200 characters.
- One active global slot after assembly: at most 8,000 characters.
- One focus fragment: at most 1,200 characters.
- All active focus fragments together: at most 12,000 characters.

Low-yield or refuted hypotheses are evidence for better wording, not a reason to stop
looking in that area. Do not turn a warning into a ban, delete a defect class, change the
locked skeleton, or emit prose outside the edit commands.
