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
import hashlib
import json
import pathlib
import re
import sys

PAT = re.compile(r"tokens\s+used\s*:?\s*([\d,]+)|tokens\s+used\s*$", re.I)
ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCES_RULE = ROOT / "1_LLM_With_Static_Analyzer/agents/sources.md"


def _dicts(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _dicts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _dicts(item)


def usage_of(log):
    try:
        lines = pathlib.Path(log).read_text(errors="replace").splitlines()
    except OSError:
        return None, None, None
    got = (None, None, None)
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        for item in _dicts(event):
            keys = set(item)
            if not keys & {"input_tokens", "output_tokens", "total_tokens"}:
                continue
            try:
                inp = int(item["input_tokens"]) if item.get("input_tokens") is not None else None
                out = int(item["output_tokens"]) if item.get("output_tokens") is not None else None
                total = int(item["total_tokens"]) if item.get("total_tokens") is not None else None
            except (TypeError, ValueError):
                continue
            if total is None and inp is not None and out is not None:
                total = inp + out
            got = (total, inp, out)
    return got


def audit_of(path):
    try:
        return json.loads(pathlib.Path(path).read_text(encoding="utf-8")) or {}
    except (OSError, ValueError):
        return {}


def source_sha():
    try:
        return "sha256:" + hashlib.sha256(SOURCES_RULE.read_bytes()).hexdigest()
    except OSError:
        return None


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
    ap.add_argument("--audit", default="")
    ap.add_argument("--stage", required=True, help="s1_triage|s1_hunt|s1_form|s2_gen|s2_retry")
    ap.add_argument("--id", required=True, help="the candidate id or the bundle id")
    ap.add_argument("--model", default="")
    ap.add_argument("--effort", default="")
    ap.add_argument("--try", dest="try_", type=int, default=1)
    ap.add_argument("--ok", default="0")
    ap.add_argument("--seconds", type=float, default=None)
    ap.add_argument("--prompt-bytes", dest="pbytes", type=int, default=None)
    a = ap.parse_args(argv[1:])
    tot, inp, out = usage_of(a.log)
    if tot is None:
        tot = total_of(a.log)
    log_path = pathlib.Path(a.log)
    default_audit = log_path.parent / "audit" / f"{log_path.name}.json"
    audit = audit_of(a.audit or default_audit)
    row = {"at": datetime.datetime.now().astimezone().isoformat(),
           "stage": a.stage, "id": a.id, "model": a.model, "effort": a.effort,
           "try": a.try_, "ok": a.ok in ("1", "true", "True"),
           "seconds": a.seconds, "prompt_bytes": a.pbytes,
           "total_tokens": tot, "input_tokens": inp, "output_tokens": out,
           "external_tool_uses": int(audit.get("external_tool_uses") or 0),
           "sources_rule_sha256": audit.get("sources_rule_sha256") or source_sha(),
           "sandboxed": bool(audit.get("sandboxed")),
           "sandbox_bind_sha256": audit.get("sandbox_bind_sha256"),
           "note": ("the Codex JSON event stream supplied token usage"
                    if inp is not None or out is not None
                    else "the codex output gives only the total - the input/output split cannot be had"
                         + ("" if tot is not None else " · the total was not in the log either"))}
    p = pathlib.Path(a.ledger)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
