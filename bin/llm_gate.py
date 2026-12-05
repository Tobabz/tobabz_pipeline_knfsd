#!/usr/bin/env python3
""" - **there is one LLM gate per round**.

Every codex call (S1 · the S2 generation · the S3 feedback · the control · the relocation) goes through this gate.
The gate looks at **one round HALT file** before calling, and counts the result after calling.

Why there has to be one: a stop mark per stage closes only that stage, so the
other stages keep calling into the same refusal until they reach their own
limits.  One mark per round stops all of them at the first refusal.

  llm_gate.py check  --at <path> [--stage S]     before calling. 3 if it is HALT
  llm_gate.py note   <rc> --at <path> [...]      after calling. 3 if it closed
  llm_gate.py halt   <kind> <reason> [--until T]   closes it by hand (the self-checks use it too)
  llm_gate.py open   --at <path>                 opens the gate (after a person has cleared it)
  llm_gate.py budget --at <path> [--tokens N] [--calls M]   the pass limits
  llm_gate.py path   --at <path>                 the path of the HALT file
  llm_gate.py status --at <path>                 the counts now

`rc` is the strand run_gen.sh and run_codex.sh write, as it is (usage_limit ·
cyber_filter · connection · timeout · bad_json · other · auth).
"""
import argparse
import datetime
import json
import os
import pathlib
import re
import sys

HARD = ("usage_limit", "auth")
MACH = ("other", "bad_json")
HALT = "LLM_HALT.json"
LEDGER = "llm_gate.jsonl"
BUDGET = "llm_budget.json"


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def round_dir(at):
    private = os.environ.get("LLM_GATE_ROOT", "").strip()
    if private:
        return pathlib.Path(private).resolve()
    p = pathlib.Path(at or ".").resolve()
    if p.is_file():
        p = p.parent
    for q in [p] + list(p.parents):
        if (q / "round.json").is_file():
            return q
        if q.name.startswith("round-") and q.parent.name == "runs":
            return q
    return p


def closed_round(rd):
    p = pathlib.Path(rd) / "round.json"
    if not p.is_file():
        return False
    try:
        return (json.loads(p.read_text(encoding="utf-8")) or {}).get("state") == "done"
    except (OSError, ValueError):
        return False


def refuse_closed_write(rd):
    if not closed_round(rd):
        return False
    print(f" !! refusing to write the LLM gate of completed round {rd}; "
          "post-round agents must use a private LLM_GATE_ROOT", file=sys.stderr)
    return True


def rows(rd):
    f = rd / LEDGER
    if not f.is_file():
        return []
    out = []
    for line in f.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def tokens_of(rd):
    tot = 0
    for p in rd.rglob("tokens.jsonl"):
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                tot += int((json.loads(line) or {}).get("total_tokens") or 0)
            except (ValueError, TypeError):
                pass
    return tot


def until_of(err):
    m = re.search(r"try again at ([^.)\n]+)", str(err or ""))
    return m.group(1).strip() if m else ""


def write_halt(rd, kind, why, until="", stage="", cid=""):
    p = rd / HALT
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    d = {"at": now(), "kind": kind, "why": why, "until": until,
         "stage": stage, "id": cid,
         "_why": " - the round's LLM gate is closed. **No stage** calls "
                 "codex. For when it clears, only what is written in `until` is looked at - "
                 "no call is made to see whether it has cleared. A person "
                 "opens it with `llm_gate.py open`."}
    p.write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n",
                 encoding="utf-8")
    return d


def over_budget(rd):
    if not (rd / BUDGET).is_file():
        return None
    try:
        b = json.loads((rd / BUDGET).read_text(encoding="utf-8")) or {}
    except ValueError:
        return None
    if not b:
        return None
    tok = tokens_of(rd) - int(b.get("base_tokens") or 0)
    cal = len(rows(rd)) - int(b.get("base_calls") or 0)
    if b.get("tokens") is not None and tok >= int(b["tokens"]):
        return ("tokens", tok, int(b["tokens"]))
    if b.get("calls") is not None and cal >= int(b["calls"]):
        return ("calls", cal, int(b["calls"]))
    return None


def cmd_check(rd, stage):
    p = rd / HALT
    if not p.is_file():
        ob = over_budget(rd)
        if ob:
            kind, now_, cap = ob
            write_halt(rd, "budget",
                       f"the pass {'token' if kind == 'tokens' else 'call'} limit of "
                       f"{cap} was reached (now {now_}) - it was blocked before calling",
                       "", stage, "")
            print(f" !! the pass limit was reached ({kind} {now_}/{cap})"
                  f"not calling", file=sys.stderr)
            return 3
        return 0
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        d = {}
    print(f" !! the round's LLM gate is closed ({d.get('kind')})"
          f"{d.get('why')}" + (f" / it clears at {d['until']}"
                               if d.get("until") else ""), file=sys.stderr)
    print(f"     the stage that closed it {d.get('stage') or '?'} · {p}", file=sys.stderr)
    print(f"     the present stage ({stage or '?'}) does not call", file=sys.stderr)
    return 3


def cmd_note(rd, rc, stage, cid, err):
    (rd / LEDGER).parent.mkdir(parents=True, exist_ok=True)
    with (rd / LEDGER).open("a", encoding="utf-8") as f:
        f.write(json.dumps({"at": now(), "stage": stage, "id": cid, "rc": rc,
                            "err": str(err or "")[:300]},
                           ensure_ascii=False) + "\n")
    rs = rows(rd)
    if rc in HARD:
        d = write_halt(rd, rc, f"{rc}: calling again changes nothing ({err})",
                       until_of(err), stage, cid)
        print(f" !! closed the round's LLM gate ({rc})"
              + (f" - it clears at {d.get('until')}" if d.get("until") else ""),
              file=sys.stderr)
        return 3
    if rc in MACH and len(rs) <= 10:
        n = sum(1 for r in rs if r.get("rc") == rc)
        if n >= 5:
            write_halt(rd, "mach_err",
                       f"the same machine error ({rc}) {n} times in the round's first {len(rs)} calls",
                       "", stage, cid)
            print(f" !! closed the round's LLM gate (the machine error {rc} {n} times)",
                  file=sys.stderr)
            return 3
    ob = over_budget(rd)
    if ob:
        kind, now_, cap = ob
        write_halt(rd, "budget",
                   f"the pass {'token' if kind == 'tokens' else 'call'} limit of {cap} "
                   f"was reached (now {now_})", "", stage, cid)
        print(f" !! the pass limit was reached ({kind} {now_}/{cap})",
              file=sys.stderr)
        return 3
    return 0


def cmd_budget(rd, tok, cal):
    d = {"at": now(), "tokens": tok, "calls": cal,
         "base_tokens": tokens_of(rd), "base_calls": len(rows(rd)),
         "_why": " - it is **this pass's limit**. It is written before the run. If the gate "
                 "goes over while counting the total, it writes a round HALT (budget). A call whose total does not "
                 "come in (one whose tokens could not be read) is counted against the call limit."}
    (rd / BUDGET).write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n",
                             encoding="utf-8")
    print(f" this pass's limits - tokens {tok} · calls {cal} "
          f"(so far tokens {d['base_tokens']} · calls {d['base_calls']})")
    return 0


def cmd_status(rd):
    rs = rows(rd)
    by = {}
    for r in rs:
        by[r.get("rc")] = by.get(r.get("rc"), 0) + 1
    print(f"  the round {rd.name} - calls {len(rs)} · tokens {tokens_of(rd)}")
    for k, v in sorted(by.items(), key=lambda kv: -kv[1]):
        print(f"    {k} {v}")
    p = rd / HALT
    print(f"    the gate: {'closed - ' + p.read_text(encoding='utf-8').strip() if p.is_file() else 'open'}")
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cmd", choices=("check", "note", "halt", "open", "budget",
                                    "path", "status"))
    ap.add_argument("args", nargs="*")
    ap.add_argument("--at", default=".")
    ap.add_argument("--stage", default="")
    ap.add_argument("--id", default="")
    ap.add_argument("--err", default="")
    ap.add_argument("--until", default="")
    ap.add_argument("--tokens", type=int, default=0)
    ap.add_argument("--calls", type=int, default=0)
    a = ap.parse_args(argv[1:])
    rd = round_dir(a.at)
    if a.cmd == "check":
        if refuse_closed_write(rd):
            return 2
        return cmd_check(rd, a.stage)
    if a.cmd == "note":
        if refuse_closed_write(rd):
            return 2
        if not a.args:
            print("write an rc", file=sys.stderr)
            return 2
        return cmd_note(rd, a.args[0], a.stage, a.id, a.err or " ".join(a.args[1:]))
    if a.cmd == "halt":
        if refuse_closed_write(rd):
            return 2
        kind = a.args[0] if a.args else "manual"
        why = " ".join(a.args[1:]) or a.err or "closed by hand"
        d = write_halt(rd, kind, why, a.until, a.stage, a.id)
        print(f"  closed the gate ({d['kind']}) -> {rd / HALT}")
        return 0
    if a.cmd == "open":
        if refuse_closed_write(rd):
            return 2
        p = rd / HALT
        if p.is_file():
            p.rename(rd / f"LLM_HALT.{now().replace(':', '')}.json")
            print(f"  opened the gate (the reason was kept in {rd}/LLM_HALT.*.json)")
        else:
            print("  the gate is already open")
        return 0
    if a.cmd == "budget":
        if refuse_closed_write(rd):
            return 2
        return cmd_budget(rd, a.tokens, a.calls)
    if a.cmd == "path":
        print(rd / HALT)
        return 0
    return cmd_status(rd)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
