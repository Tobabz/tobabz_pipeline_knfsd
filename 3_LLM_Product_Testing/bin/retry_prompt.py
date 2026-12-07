#!/usr/bin/env python3
import argparse
import json
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
S3 = HERE.parent
ROOT = S3.parent
S2 = pathlib.Path(os.environ.get("S2", ROOT / "2_LLM_Harness_Seed_Generator"))
GEN = pathlib.Path(os.environ["GEN"])
OUT = pathlib.Path(os.environ["OUT"])

RPC_FACTS = {
    "denied": "it was refused at the RPC level - it was blocked before the service code ran.",
    "denied:auth": "the RPC authentication layer refused it. It means the client and export mapping of "
                   "nfsd and lockd (svc_set_client, S0's G1 gate) does not take that source."
                   " That identity cannot reach a service function.",
    "accepted:PROG_UNAVAIL": "that program is not registered.",
    "accepted:PROG_MISMATCH": "that version is not registered.",
    "accepted:PROC_UNAVAIL": "that version does not take that procedure number.",
    "accepted:GARBAGE_ARGS": "the server could not decode the arguments - the wire format disagreed.",
}


def rpc_fact(rpcw):
    if not rpcw:
        return None
    if rpcw.startswith("denied:auth"):
        return RPC_FACTS["denied:auth"]
    return RPC_FACTS.get(rpcw) or RPC_FACTS.get(rpcw.split(":")[0]) or None


def gen_lines(g, label):
    L = [f"### {label}", ""]
    A = L.append
    A(f"how the handle is obtained: {g.get('fh')}")
    for i in g.get("identity") or []:
        A(f"identity {i['name']}: caller_name={i['caller_name']} src={i['src']} "
          f"port={i.get('port')}")
    A(f"slots: {g.get('slots')}")
    for i, st in enumerate(g.get("steps") or []):
        args = {x["path"]: x["value"] for x in st.get("args") or []}
        A(f"steps[{i}] as={st.get('as')} conn={st.get('conn')} "
          f"expect_reply={st.get('expect_reply')} overlap={st.get('overlap') or ''} "
          f"repeat={st.get('repeat') or 1} "
          f"args={json.dumps(args, ensure_ascii=False)}")
    for i, st in enumerate(g.get("teardown") or []):
        args = {x["path"]: x["value"] for x in st.get("args") or []}
        A(f"teardown[{i}] {st.get('prog')} {st.get('proc')} as={st.get('as')} "
          f"args={json.dumps(args, ensure_ascii=False)}")
    return L


def obs_lines(run, reach):
    L = []
    A = L.append
    A(f"run={run.get('run')}  as the path says={run.get('drove_path')}  "
      f"first mismatch=steps[{run.get('first_mismatch')}]")
    if run.get("why"):
        A(f"the reason: {run['why']}")
    if run.get("fh"):
        A(f"the handle obtained: {run['fh']['len']} bytes (identity {run['fh'].get('as')})")
    facts = []
    for s in run.get("steps") or []:
        got = s.get("rpc") or s.get("status")
        mark = "matches" if s.get("match") else "does not match"
        extra = ""
        if (s.get("repeat") or 1) > 1:
            extra = f"  the expected status {s.get('n_match')}/{s['repeat']} times"
        A(f"steps[{s['i']}] {s['proc']} as={s['as']} → {got}  "
          f"expected {s.get('expect_reply')}  {mark}{extra}")
        if s.get("anomalies"):
            A(f"    statuses that disagreed: {s['anomalies']}")
        for row in (s.get("ops_statuses") or [])[:3]:
            A("    ops: " + ", ".join(
                f"{x.get('op')}={x.get('status')}" for x in (row or [])))
        for m in (s.get("ops_expect_missed") or [])[:4]:
            A(f"    an op expectation disagreed: ops[{m.get('j')}] {m.get('op')} - got "
              f"{m.get('observed')}, expected {m.get('expect')}")
        f = rpc_fact(s.get("rpc"))
        if f and f not in facts:
            facts.append(f)
    for s in run.get("teardown") or []:
        got = s.get("rpc") or s.get("status") or s.get("error")
        A(f"teardown[{s['i']}] {s.get('proc')} → {got}")
    if facts:
        A("")
        A("what the observation means:")
        for f in facts:
            A(f"  - {f}")
    A("")
    A(f"gcov reach: {reach.get('reached_n')}/{reach.get('measurable_n')} "
      f"({reach.get('reach')})")
    for t in reach.get("targets") or []:
        if t.get("reached") is None:
            continue
        A(f"  {t['fn']:28s} calls={t['calls']}  "
          f"{'reached' if t['reached'] else 'not reached'}")
    if reach.get("missing"):
        A(f"  the functions not reached: {reach['missing']}")
    A("")
    A(f"the gate: {reach.get('gate')}  the reason: {reach.get('gate_why')}")
    return L


BUILD_RULES = """
The refusal above is **a static check.** It failed before anything was sent to the server. No measurement
was spent, so there is no observation and the refusal reason is all there is.

Give it again. The rules are as they were at the start, with the following added.

  **The number, order, prog and proc of the steps can be changed.** If the refusal reason is of the kind "that
    procedure cannot be written", **go to another procedure that reaches the same target function** - use only
    one from the "fields these steps use" table above. Apart from that, fix only what the refusal reason
    points at and leave what was right as it is.
  If it is "there is no teardown", put steps that undo the state steps left behind into teardown.
    Pick from the "procedures that can be used in teardown" list above. A SHARE is undone with an UNSHARE and
    a LOCK with an UNLOCK. Always write a role=fixed field **in the teardown steps too**,
    even at its default.
  If it is "an out-of-export identity", read "the constraints of the lab" above again. From that address not one line
    of the service code is reached - to make the attacker another host, vary caller_name
    from the same in-export address.
  If it is "a field that is not in the table" or "an unknown role", use only a name from the "fields these steps use" table above.
  If you judge that it cannot be fixed, give it as it is with the reason you judged so."""


RULES = """
The observation above is **measured.** Where it disagrees with the record's prose, the observation is right.

Give it again. The rules are as they were at the start, with the following added.

  **The number, order, prog and proc of the steps can be changed.** If "the functions not reached" above is the same
    twice or more, it is not the value but the **path** that is wrong - pick another procedure or
    another order that reaches that function (only a procedure from the table above). Keep the functions that were reached.
  Otherwise fix only what disagrees with the observation. Leave what was right as it is.
  **Do not give an answer you have already given.** Every previous attempt is written above, with its result.
  Tell apart whether it was `expect_reply` that was wrong or the identity, connection or value.

  **Do not change the arguments of an oracle step (`oracle_steps`).** That step's response is what the oracle
  judges and it is already left out of the path check. Even if it looks as though it was caught there, that is
  not a failure - the kernel may have **refused it correctly**, and that is a refutation, which is
  **an outcome**. Shaking that step's value until the forbidden response comes out makes the verdict false
 .
    If another step of the same identity succeeded and only one step was blocked, it is that step's identity, connection or value.
    If it was refused at the RPC level, that identity cannot reach the service - look at src and port again.
  If a field the builder filled is written above, that is a field you left out. Write it yourself this time.
  Read again what position the record gives the attacker. If `impact` and `preconditions` say
    "export-authorized", the attacker is inside the export too.
  If you judge that it cannot be fixed, give it as it is with the reason you judged so - giving the same value again is
    an answer too. But it has to explain the observation."""


def attempt_dirs(adir, upto=None):
    out = []
    if not pathlib.Path(adir).is_dir():
        return out
    for d in sorted(pathlib.Path(adir).iterdir()):
        if not d.is_dir():
            continue
        if d.name.isdigit():
            out.append(("", int(d.name), d))
        else:
            for s in sorted(d.iterdir()):
                if s.is_dir() and s.name.isdigit():
                    out.append((d.name, int(s.name), s))
    out.sort(key=lambda t: (t[0], t[1]))
    if upto is not None and out:
        cur = out[-1][0]
        out = [t for t in out if t[0] != cur or t[1] <= upto]
    return out


def diag_lines(cid):
    q = OUT.parent / "diag" / f"{cid}.json"
    try:
        d = json.loads(q.read_text())
    except Exception:
        return []
    L = ["", "## What the diagnosis picked up (gcov · the premises)", "",
         f"the strand: **{d.get('category')}** - {d.get('why')}", ""]
    ln = d.get("line") or {}
    if ln.get("file"):
        L.append(f"the target line `{ln['file']}:{ln.get('line')}` - executions "
                 f"{ln.get('count')} · branches {ln.get('branches_pct')}")
        b = ln.get("branch_before") or {}
        if b:
            L.append(f"  the branch in front of it `:{b.get('line')}` - executions {b.get('count')} · "
                     f"branches {b.get('branches_pct')}. **If that branch could not be "
                     f"turned either way, that is where it was blocked.**")
        L.append("")
    s3 = d.get("s3") or {}
    if s3.get("missing"):
        L.append(f"the functions not reached (to the end): {s3['missing']}")
    if s3.get("first_mismatch") is not None:
        L.append(f"the first step that disagreed: steps[{s3['first_mismatch']}]")
    um = [p_ for p_ in (d.get("premises") or []) if p_.get("met") is False]
    if d.get("unmet") or um:
        L.append("")
        L.append("**premises that were not met** - if these can be made with the harness and the seed, write them:")
        for p_ in (d.get("unmet") or [])[:6]:
            L.append(f"  · ({p_.get('kind')}) {str(p_.get('what'))[:160]}")
        for p_ in um[:6]:
            L.append(f"  · ({p_.get('kind')}) {str(p_.get('what'))[:160]}")
    for s in d.get("s4") or []:
        L.append("")
        L.append(f"S4 {s.get('kernel')}: {s.get('verdict')} - of the "
                 f"{s.get('executions_run')} executions, {s.get('drove_path')} drove the path"
                 + (" · the budget was used up" if s.get("time_budget_hit") else ""))
    return L


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("cand_id")
    ap.add_argument("--attempt", type=int, default=None)
    ap.add_argument("--prompt", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--judge", default=None,
                    help="machine-checked S3 judge decision with concrete retry instructions")
    a = ap.parse_args(argv[1:])
    cid = a.cand_id
    base = pathlib.Path(a.prompt or GEN / "out/gen_prompts" / f"{cid}.md")
    if not base.exists():
        sys.exit(f"missing: {base}")
    adir = OUT / "attempts" / cid
    att = attempt_dirs(adir, a.attempt)
    att_bad = [t for t in att if not ((t[2] / "gen.json").exists()
                                      and (t[2] / "reach.json").exists())]
    att = [t for t in att if t not in att_bad]
    out = pathlib.Path(a.out or OUT / "retry_prompts" / f"{cid}.md")
    bf = GEN / "out/build" / f"{cid}.json"
    if not att and bf.exists():
        b = json.loads(bf.read_text())
        L = [base.read_text().rstrip(), "", "<!--trim 90-->",
             "## The answer you gave was refused by the build", ""]
        gp = GEN / "out/gen" / f"{cid}.json"
        if gp.exists():
            L += gen_lines(json.loads(gp.read_text()), "the answer you gave")
            L.append("")
        L += [f"the time of the refusal: {b.get('at')}", "", "### The reason for the refusal", "",
              f"  {b.get('why')}"]
        L += diag_lines(cid)
        L += ["", "## What to fix", BUILD_RULES]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(L) + "\n")
        print(f"-> {out}  ({out.stat().st_size} bytes, a build refusal)")
        return 0
    if not att:
        sys.exit(f"there is neither an attempt record nor a build refusal record: {adir}"
                 + (f" (the {len(att_bad)} attempts with no measurement record were skipped)"
                    if att_bad else ""))

    L = [base.read_text().rstrip(), "", "<!--trim 90-->",
         "## The previous attempts", ""]
    multi = len({t[0] for t in att}) > 1
    for tag, n, d in att:
        lbl = f"{n} ({tag})" if multi and tag else str(n)
        g = json.loads((d / "gen.json").read_text())
        run = json.loads((d / "run.json").read_text()) \
            if (d / "run.json").exists() else {}
        reach = json.loads((d / "reach.json").read_text())
        sd = json.loads((d / "seed.json").read_text()) \
            if (d / "seed.json").exists() else {}
        L += gen_lines(g, f"attempt {lbl} - the answer you gave")
        der = sd.get("derived") or []
        if der:
            L.append("")
            L.append("the fields the builder filled (these are what you left out):")
            for x in der:
                L.append(f"  {x.get('at')} {x.get('path')} = {x.get('value')!r}"
                         f"  ({x.get('from')})")
        L.append("")
        L.append(f"#### Attempt {lbl} - what was observed on the server")
        L.append("")
        L += obs_lines(run, reach)
        L.append("")
    if bf.exists():
        b = json.loads(bf.read_text())
        last = max([t[2].stat().st_mtime for t in att] or [0])
        try:
            import datetime as _dt
            newer = _dt.datetime.fromisoformat(b.get("at")).timestamp() > last
        except Exception:
            newer = True
        if newer:
            L += ["#### The answer given after that was refused by the build", "",
                  f"the time of the refusal: {b.get('at')}", "", f"  {b.get('why')}", ""]
    L += diag_lines(cid)
    L.append("")
    L.append("## What to fix")
    L.append(RULES)
    if a.judge:
        j = json.loads(pathlib.Path(a.judge).read_text())
        ans = j.get("answer") or {}
        L += ["", "## Machine-checked S3 judge instruction", "",
              str(j.get("instruction") or ans.get("instruction") or ""), "",
              "The actionable gate change is:", "```json",
              json.dumps(ans.get("retry") or {}, ensure_ascii=False, indent=1), "```"]
        if (ans.get("expected_order") or {}).get("change"):
            L += ["", "The judge cited source for this corrected `expected_order`:", "",
                  "```json", json.dumps(ans["expected_order"], ensure_ascii=False, indent=1), "```"]
        L += ["", "The immutable trigger_point must remain byte-for-byte unchanged."]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(L) + "\n")
    print(f"-> {out}  ({out.stat().st_size} bytes, {len(att)} attempts"
          + (f", {len(att_bad)} attempts skipped for an incomplete record" if att_bad else "")
          + ")")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
