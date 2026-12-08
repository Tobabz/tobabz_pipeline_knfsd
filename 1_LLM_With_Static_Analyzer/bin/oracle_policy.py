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
    "leak": "kmemleak. Name **the object that leaks** — its allocation site and "
            "type — and the step that should have freed it.",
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
    kinds = (d.get("oracle_policy") or {}).get("kinds") or ["sanitizer", "leak"]
    ks = d.get("kernels") or {}

    live, parked = [], []
    for name, k in sorted(ks.items()):
        if k.get("gcov"):
            continue
        pres = [p for p in (k.get("oracle_match") or []) ]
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
          "Do not emit a candidate whose consequence cannot be reported by a kernel checker",
          "or kmemleak. A wrong response code, return value, or other protocol mismatch is",
          "outside this pipeline when it has no checker-visible or kmemleak-visible effect.",
          "",
          "For KCSAN candidates, keep only races that cause a memory error (use-after-free, out-of-bounds, double-free) or corrupt an object, lock, or state value. Harmless statistics and debug counters are not candidates.",
          "Write one sentence in `race_consequence` naming what is corrupted or which memory error follows.",
          "",
          "A wrong oracle costs a harness, a reach measurement and a fuzzing budget before",
          "anyone notices — so claim only what the machine will really show.", ""]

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
                  "interesting because of what it does. A concurrency candidate must say in `race_consequence` what memory error or state corruption follows. If the race lets one path free an",
                  "object while another still holds the pointer, the honest and *verifiable*",
                  f"oracle is `{live_pres[0]} slab-use-after-free in <fn>` — not",
                  "`KCSAN: data-race in <a> / <b>`. Same for a torn length or index that",
                  "then gets used to read or write: name the out-of-bounds access.",
                  "",]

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
