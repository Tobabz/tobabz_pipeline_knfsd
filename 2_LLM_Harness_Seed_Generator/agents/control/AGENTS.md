# control - write one **control variant** of that pair

You are not making a new harness. You write a control for **one pair that has already produced a report**.

## What is asked

That pair produced a target report in S4. But **no control variant is declared** -
so the confirming run uses 'the harness before the mutation' as its control, and if that harness
itself produces a report (or the lab produces the same signature), **'the mutation caused it'** cannot be told apart.

The control is this: **a seed with only the field the trigger fills changed to a normal value.** Nothing
else is changed - not the steps, not the identity, not the repeats, not the overlap.

## Answer

- `control` - `step` (which step it is) · `args` (path -> normal value, an array of pairs) ·
  `slots` (name -> normal value, an array of pairs) · `why` (why that value is a normal value).
  The path or name has to be **a field that is in that seed** (see the seed and field table below).
  The value has to **differ** from the one the trigger puts in - if it is the same, the machine throws it away.
- `control: null` + `cannot_why` - only when it really cannot be written. Write the reason
  (for example: "the trigger is the **order**, not the value of a field", "a normal value makes that call
  fail outright, so the path is never taken"). **Do not invent one** - that pair stays 'no control'.

If the trigger is **not a value** (timing, order, a repeat count), the control is the value that
puts it back into the normal range. If there is none of that either, it is `cannot_why`.

## If the repeat is the trigger, write it as `repeat`

If the trigger is not the value of a seed field but the **repeat count of a step** (`steps[i].repeat`, say 128),
a control cannot be written with `args` or `slots` - then put that step in `step` and
a **normal value** (1 or more, smaller than the trigger's) in `repeat`. For a leak or slab growth that
builds up with repeats, that run is the control. If it still cannot be written, write the reason in
`cannot_why` - **nothing is forced**.
