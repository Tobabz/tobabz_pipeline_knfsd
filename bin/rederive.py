#!/usr/bin/env python3
"""**It sends a record whose path is wrong back to S1 once**.





What it does. It attaches **what the measurement said** to that candidate's **original bundle prompt**
(1_llm/bundles/<b>.md - the code, calls and structs the hunter saw are still in it) and asks the same hunter
(the same lens and effort) once more. A finding that comes back goes in through `pool.py ingest` and gets a **new candidate
id** - the original record is not removed (it stays as a strand, as it was).

The limit is **once per candidate** (`1_llm/rederive/done/<cid>`). Asking once more is not free,
and if asking twice points at the same place again, that is not a problem with the record.

  python3 bin/rederive.py --round runs/<round> [--limit N] [--dry]

When it is done, run `pool.py ingest -> recheck -> fold -> export` to write for_s2 again.
A new candidate rides **from S2** (the next S2 and S3 pass picks it up).
"""
import argparse
import datetime
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
S1 = ROOT / "1_LLM_With_Static_Analyzer"


def jl(p):
    p = pathlib.Path(p)
    out = []
    if p.is_file():
        for l in p.read_text().splitlines():
            if l.strip():
                try:
                    out.append(json.loads(l))
                except ValueError:
                    pass
    return out


def _pool_env(rd):
    state = json.loads((pathlib.Path(rd) / "round.json").read_text())
    number = state.get("round")
    if not isinstance(number, int) or number < 1:
        raise RuntimeError(f"round.json has no positive integer round: {number!r}")
    return dict(os.environ, CID_PREFIX=f"r{number}-",
                POOL_SRC_NAMESPACE="rederive")


def evidence(rd, cid):
    L = []
    r = {}
    p = rd / "3_test/reach" / f"{cid}.json"
    if p.is_file():
        try:
            r = json.loads(p.read_text())
        except Exception:
            r = {}
    if r:
        L.append(f"- reached {r.get('reached_n')}/{r.get('measurable_n')} · "
                 f"gate={r.get('gate')} · drove the path={r.get('drove_path')}")
        if r.get("gate_why"):
            L.append(f"- the reason: {str(r['gate_why'])[:300]}")
        if r.get("missing"):
            L.append(f"- **the functions never reached**: {r['missing']}")
        for f in (r.get("targets") or r.get("funcs") or [])[:14]:
            if isinstance(f, dict):
                L.append(f"  · {f.get('fn')} — calls={f.get('calls')} "
                         f"({f.get('file')})")
    d = rd / "diag" / f"{cid}.json"
    if d.is_file():
        try:
            dd = json.loads(d.read_text())
        except Exception:
            dd = {}
        ln = dd.get("line") or {}
        if ln.get("file"):
            L.append(f"- the target line `{ln['file']}:{ln.get('line')}` executions "
                     f"{ln.get('count')} · branches {ln.get('branches_pct')}")
            b = ln.get("branch_before") or {}
            if b:
                L.append(f"  · the branch in front `:{b.get('line')}` executions {b.get('count')} "
                         f"- if it was blocked here, **a way to turn that branch** is needed")
        if dd.get("why"):
            L.append(f"- the diagnosis: {str(dd['why'])[:300]}")
    run = rd / "3_test/run" / f"{cid}.json"
    if run.is_file():
        try:
            rr = json.loads(run.read_text())
        except Exception:
            rr = {}
        for s in (rr.get("steps") or [])[:10]:
            L.append(f"  · steps[{s.get('i')}] {s.get('prog')} {s.get('proc')} "
                     f"-> {s.get('status')} (expected {s.get('expect_reply')})")
    gu = [g for g in jl(rd / "3_test/gate/given_up.jsonl")
          if g.get("cand_id") == cid]
    if gu:
        L.append(f"- the reason it gave up: {str(gu[-1].get('why'))[:300]}")
    return L


TASK = """

## What the measurement said - **build the path again** (one feedback)

The candidate that came out of this bundle was made into a harness and **sent in a real lab.** Below is that measurement.
It broke off repeatedly at the same place - that is, **the path the record wrote (which procedure reaches which
function) is wrong, or it is a way that cannot be reached**. Changing the values and the order is what S2 already did three
times, and that did not fix it.

{body}

### What to do this time

- Look again for **another way** to the same defect place (or another place inside the same bundle).
  Which procedure, which op and which premise **really** goes through that line.
- Look at "the functions never reached" and "the branch in front" above - if that branch could not be turned
  either way, it was blocked before it, and the way has to be built again from before it.
- If you judge that there is **no** way, empty `findings` and write that reason in `refuted`.
  That is a result too (it is not asked again).
- Do not repeat the candidate above as it is. Writing the same path again makes this call a waste.
"""


def is_record_path_wrong(row):
    if row.get("kind") == "record_path_wrong":
        return True
    attempts = row.get("attempts") or []
    return bool(attempts and attempts[-1].get("gate") == "record_path_wrong")


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--round", required=True)
    ap.add_argument("--limit", type=int, default=0, help="the limit on the number of bundles (0=all)")
    ap.add_argument("--dry", action="store_true")
    a = ap.parse_args(argv[1:])
    rd = pathlib.Path(a.round)
    if not rd.is_absolute():
        rd = ROOT / rd
    out = rd / "1_llm/rederive"
    done = out / "done"
    done.mkdir(parents=True, exist_ok=True)
    pool = rd / "1_llm/pool"

    want = sorted({g["cand_id"] for g in jl(rd / "3_test/gate/given_up.jsonl")
                   if is_record_path_wrong(g)})
    todo = [c for c in want if not (done / c).exists()]
    print(f"record_path_wrong {len(want)} · not sent back yet {len(todo)}")
    if not todo:
        return 0
    by_b, recs = {}, {}
    for cid in todo:
        p = pool / "inbox" / f"{cid}.json"
        if not p.is_file():
            print(f"  (x) {cid} - there is no record")
            continue
        r = json.loads(p.read_text())
        recs[cid] = r
        by_b.setdefault(r.get("bundle_id") or "?", []).append(cid)
    if a.limit:
        by_b = dict(sorted(by_b.items())[:a.limit])
    (out / "in").mkdir(parents=True, exist_ok=True)
    made = []
    for b, cids in sorted(by_b.items()):
        base = rd / "1_llm/bundles" / f"{b}.md"
        if not base.is_file():
            print(f"  (x) {b} - there is no bundle prompt ({cids})")
            continue
        body = []
        for cid in cids:
            h = (recs[cid].get("hypothesis") or {})
            body.append(f"#### The candidate `{cid}` - {h.get('class')} @ "
                        f"{json.dumps(h.get('location'), ensure_ascii=False)}")
            body.append("")
            body.append("the path that candidate wrote:")
            for i, s in enumerate(h.get("trigger") or []):
                body.append(f"  {i}. {s.get('prog')}:{s.get('proc')} — "
                            f"{str(s.get('path'))[:160]}")
            body.append("")
            body += evidence(rd, cid)
            body.append("")
        (out / "in" / f"{b}.md").write_text(
            base.read_text().rstrip() + TASK.format(body="\n".join(body)))
        made.append((b, cids))
    if not made:
        return 0
    agent = ((recs[made[0][1][0]].get("run") or {}).get("dir") or "").rsplit("/", 1)[-1] \
        or "memory"
    eff = (recs[made[0][1][0]].get("run") or {}).get("effort") or "xhigh"
    print(f"  asking the hunter `{agent}` (effort={eff}) again about {len(made)} bundles")
    if a.dry:
        for b, cids in made:
            print(f"    {b}: {cids}  → {out / 'in' / (b + '.md')}")
        return 0
    subprocess.run(["python3", str(S1 / "bin/stamp_run.py"),
                    "--out", str(out / "in"), "--stage", "bundles",
                    "--label", "production",
                    "--in-dir", str(rd / "1_llm/bundles")], check=False)
    env = dict(os.environ, EFFORT=eff, TOKENS=str(rd / "tokens.jsonl"),
               LABEL="production")
    rc = subprocess.run(["bash", str(S1 / "bin/run_codex.sh"), "hunt",
                         str(out / "in"), str(out / "hunt"), agent],
                        env=env).returncode
    print(f"  the hunter call rc={rc}")
    got = sorted((out / "hunt").glob("*.json"))
    if not got:
        print("  !! no answer came back - the feedback is not marked (it can be called again)")
        return 1
    pool_env = _pool_env(rd)
    for cmd in (["ingest", str(out / "hunt")], ["recheck"], ["fold"], ["export"]):
        subprocess.run(["python3", str(S1 / "bin/pool.py"), "--pool", str(pool)]
                       + cmd, check=False, env=pool_env)
    for b, cids in made:
        n = 0
        q = out / "hunt" / f"{b}.json"
        if q.is_file():
            try:
                n = len(json.loads(q.read_text()).get("findings") or [])
            except Exception:
                n = 0
        for cid in cids:
            (done / cid).write_text(json.dumps(
                {"at": datetime.datetime.now().astimezone().isoformat(),
                 "bundle": b, "agent": agent, "effort": eff, "findings": n,
                 "_why": "a record whose path was wrong was sent back to S1 once. "
                         "The limit is once - the original record is still there as it was"},
                ensure_ascii=False) + "\n")
        print(f"    {b}: findings {n} ({', '.join(cids)})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
