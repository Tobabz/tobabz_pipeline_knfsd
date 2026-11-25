#!/usr/bin/env python3
"""It writes the token usage of one LLM call into the ledger.


  
  

**codex gives only the total.** At the end of the log there
    tokens used
    39,046
are two lines, with no input/output split and no cache hits. A value that cannot be had is left
`null` and `note` says so - writing 0 would make the total false.

The ledger is one call per line (JSON Lines). A failed call is written too - a failed
call spends tokens as well.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys

PAT = re.compile(r"tokens\s+used\s*:?\s*([\d,]+)|tokens\s+used\s*$", re.I)


def total_of(log):
    try:
        lines = pathlib.Path(log).read_text(errors="replace").splitlines()
    except OSError:
        return None
    got = None
    for i, l in enumerate(lines):
        m = PAT.search(l)
        if not m:
            continue
        v = m.group(1)
        if not v and i + 1 < len(lines):
            v = lines[i + 1].strip()
        if v and re.fullmatch(r"[\d,]+", v):
            got = int(v.replace(",", ""))
    return got


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ledger", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--stage", required=True, help="s1_triage|s1_hunt|s1_form|s2_gen|s2_retry")
    ap.add_argument("--id", required=True, help="the candidate id or the bundle id")
    ap.add_argument("--model", default="")
    ap.add_argument("--effort", default="")
    ap.add_argument("--try", dest="try_", type=int, default=1)
    ap.add_argument("--ok", default="0")
    ap.add_argument("--seconds", type=float, default=None)
    ap.add_argument("--prompt-bytes", dest="pbytes", type=int, default=None)
    a = ap.parse_args(argv[1:])
    tot = total_of(a.log)
    row = {"at": datetime.datetime.now().astimezone().isoformat(),
           "stage": a.stage, "id": a.id, "model": a.model, "effort": a.effort,
           "try": a.try_, "ok": a.ok in ("1", "true", "True"),
           "seconds": a.seconds, "prompt_bytes": a.pbytes,
           "total_tokens": tot, "input_tokens": None, "output_tokens": None,
           "note": "the codex output gives only the total - the input/output split cannot be had"
                   + ("" if tot is not None else " · the total was not in the log either")}
    p = pathlib.Path(a.ledger)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
