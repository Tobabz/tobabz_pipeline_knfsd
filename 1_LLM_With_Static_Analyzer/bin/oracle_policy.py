#!/usr/bin/env python3
import json
import os
import pathlib
import sys

KIND_HOWTO = {
    "sanitizer": "the kernel prints a report. **Start the text with the "
                 "sanitizer's own name**, then the report class, then the "
                 "function (`KASAN: slab-out-of-bounds in "
                 "<fn>`). The name selects the kernel the "
                 "harness runs on, and the function tells our target firing "
                 "from something else firing. Reading uninitialized memory — "
                 "branching on it, using it as a length, or sending it back in "
                 "a response — is **KMSAN** (`BUG: KMSAN: uninit-value in "
                 "<fn>`), which cannot be built together with KASAN or KCSAN "
                 "(lib/Kconfig.kmsan) and so lives in a lab of its own.",
    "assert": "a response assertion, **computed by machine.** Name the step, "
              "the response field, and the comparison **as an expression a "
              "program can evaluate** (`len(resp.resok.data) <= req.count`, "
              "`status == 'NFS3ERR_INVAL'`, `resp.resok.count in [0, "
              "req.count]`) — never a sentence of prose. Give the evidence (the "
              "RFC clause or the kernel line that forbids it) and **the control "
              "variant**: the same request with the trigger value put back to a "
              "normal one, which must come back correct. Downstream reports it "
              "only when the trigger violates the expression **and the control "
              "satisfies it** - the control is part of the verdict.",
    "probe": "a kernel-state observation. Write **the function to attach to**, "
             "**the value to read** there (a refcount, a return value, a "
             "pointer, a list length), and **the value you expect** when the "
             "defect is present.",
    "leak": "kmemleak. Name **the object that leaks** — its allocation site and "
            "type — and the step that should have freed it.",
    "inject": "the defect only shows under failure injection. Write **the point "
              "to fail**, **which call of it** (the Nth), and **the return "
              "value**. A finding from this oracle is still reported, but it is "
              "marked **failure injection needed** and counted separately from "
              "one that reproduces without injection.",
}

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
LAB_JSON = pathlib.Path(os.environ.get(
    "LAB_JSON", ROOT / "0_Pipeline_Preparation" / "lab.json"))


def main():
    if not LAB_JSON.exists():
        print(f"there is no lab definition: {LAB_JSON}", file=sys.stderr)
        return 1
    d = json.loads(LAB_JSON.read_text(encoding="utf-8"))
    kinds = (d.get("oracle_policy") or {}).get("kinds") or ["sanitizer", "assert"]
    ks = d.get("kernels") or {}

    live, parked = [], []
    for name, k in sorted(ks.items()):
        if k.get("gcov"):
            continue
        pres = [p for p in (k.get("oracle_match") or []) if p != "assert"]
        if not pres:
            continue
        (live if k.get("enabled", True) else parked).append((name, pres))

    L = ["", "# Oracle policy — generated from `lab.json`, overrides anything below", ""]
    L += ["This block is generated from the lab definition for **this** round. Where the",
          "prose further down disagrees with this block, **this block wins.**", ""]

    L += ["## Oracle kinds collected this round", ""]
    L += ["Success is **a defect verified by a machine oracle.** Pick the kind that can",
          "actually observe this defect; the kind does not rank the finding.", ""]
    for k in kinds:
        L += [f"- `{k}` — {KIND_HOWTO.get(k, 'no guidance declared for this kind')}"]
    L += ["",
          "**Do not filter by defect kind.** A defect that only a response assertion or a",
          "state probe can see is collected exactly like a sanitizer one. Leave the oracle",
          "empty only when **none** of the kinds above can judge it — then say in the",
          "finding why each of them cannot, and the record is kept for a later round (it is",
          "not thrown away).", ""]
    if [k for k in ("assert", "probe", "leak", "inject") if k in kinds]:
        L += ["A wrong oracle costs a harness, a reach measurement and a fuzzing budget",
              "before anyone notices — so claim only what the machine will really show.", ""]

    if live:
        L += ["## Sanitizers that can be verified this round", ""]
        for name, pres in live:
            L += [f"- **{name}** — {', '.join('`' + p + '`' for p in pres)}"]
        L += ["",
              "An oracle whose `match` starts with one of these prefixes is run end to end:",
              "harness, reach measurement, then the kernel's own report decides it.", ""]

    if parked:
        L += ["## Sanitizers recorded but NOT run this round", ""]
        for name, pres in parked:
            L += [f"- **{name}** — {', '.join('`' + p + '`' for p in pres)}"]
        L += ["",
              "These are still worth reporting when they are the honest oracle — the record",
              "is kept and a later round picks it up. But **no harness is built** for them",
              "now, so they produce no result in this round.", ""]
        live_pres = [p for _n, ps in live for p in ps]
        if live_pres:
            L += ["**So: if the defect has a consequence that one of the verifiable",
                  "sanitizers above would print, write the oracle for that consequence",
                  "instead.** A data race is not interesting because it is a race; it is",
                  "interesting because of what it does. If the race lets one path free an",
                  "object while another still holds the pointer, the honest and *verifiable*",
                  f"oracle is `{live_pres[0]} slab-use-after-free in <fn>` — not",
                  "`KCSAN: data-race in <a> / <b>`. Same for a torn length or index that",
                  "then gets used to read or write: name the out-of-bounds access.",
                  "",
                  "Reach for the parked prefix only when the race has **no** such",
                  "consequence — when the worst case really is just an inconsistent value",
                  "read. Then say so, and expect the candidate to wait.", ""]

    sc = d.get("server_concurrency") or {}
    if sc:
        L += ["## What can actually run concurrently in this server", ""]
        nth = sc.get("lockd_threads")
        if nth == 1:
            L += ["**lockd has exactly one service thread.** Two NLM requests therefore",
                  "**never** run at the same time inside the server: give two NLM steps the",
                  "same overlap and only the transport overlaps — the server still handles",
                  "them one after the other. A race between two NLM procedures is not a",
                  "finding, it is impossible. Do not write one.", ""]
        with_ = sc.get("concurrent_with_nlm") or []
        if with_:
            L += [f"The contexts that **do** run concurrently with lockd: "
                  f"{', '.join('`' + x + '`' for x in with_)}.", "",
                  "So a race hypothesis has to pair a lockd path with one of those — an",
                  "`nfsd` thread touching the same file, or the completion of lockd's own",
                  "callback in `rpciod`. Name the other side explicitly in `trigger`: say",
                  "which context it is and what it does. If the only other side you can name",
                  "is another NLM request, you do not have a race.", ""]
        for k in ("_lockd_why", "_concurrent_why"):
            if sc.get(k):
                L += [f"> {sc[k]}", ""]

    sys.stdout.write("\n".join(L) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
