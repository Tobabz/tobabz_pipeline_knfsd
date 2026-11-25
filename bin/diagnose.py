#!/usr/bin/env python3
import argparse
import collections
import hashlib
import datetime
import json
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "3_LLM_Product_Testing/bin"))
sys.path.insert(0, str(ROOT / "2_LLM_Harness_Seed_Generator/bin"))
os.environ.setdefault("PREP", str(ROOT / "0_Pipeline_Preparation"))

A_RULES = [
    ("packet_shape",
     r"\bsegments?\b|FIN-bearing|out-of-order|page fragment|"
     r"TCP-stream byte|withholding",
     "the harness language writes **one RPC = one step** and the connection actions (open · close · reset · "
     "reconnect · listen · await_callback). **The shape of the byte stream** - a TCP fragment boundary, a "
     "segment with a FIN, a record held back - has no field to be written in"),
    ("cpu_timing",
     r"different CPUs|same CPU|preempt",
     "which CPU receives it, and at which instruction it is preempted, is not for the harness to pick"),
    ("alloc_failure",
     r"allocation fails|allocation failure|fails to allocate|credential "
     r"allocation|rpc_create|memory pressure|under memory|\bENOMEM\b",
     "it is the premise of an error path - an allocation has to fail. It cannot be made with a request and "
     "is made only with the **inject oracle (failslab)**. It has to be an allocation with a dedicated cache"),
    ("upper_server_role",
     r"metadata server|pNFS .*mount|controlled by the peer|re-?export",
     "that premise only becomes true if **we play the upstream server** (the side the target server uses as "
     "its server). Our role is the client, which is outside the target profile"),
]
C_RULES = [
    ("concurrency",
     r"concurrent|\brace\b|overlap|simultaneous|at least two|two more|"
     r"another nfsd|another thread|while .*(?:runs|is in progress|in flight)|"
     r"in-?flight|between .{0,40}\band\b|"
     r"\bafter .{0,60}(?:drops|releases|frees|returns|replaces)\b|"
     r"\bbefore .{0,60}(?:reads|uses|calls|frees|replaces)\b",
     "it is a premise that is true only when two things **overlap** - it is made only with a contending step (contend), "
     "a repeat block (repeat_blocks) or an overlap"),
    ("expiry",
     r"timeout|NLM_TIMEOUT|expire|elapsed|next_gc|h_expires|grace period has|"
     r"\buntil\b|after the server grace",
     "it is a premise that becomes true only **as time passes** (a timer, an expiry, GC). The harness language has "
     "no waiting step - for now there is only the callback soft timeout (`deferred_wait_s`)"),
]
D_RULES = [
    ("export_facility",
     r"OverlayFS|GFS2|ext4|subtree|\bDLM\b|filesystem|backed by|"
     r"two distinct exports|same export|another export|fsid|crossmnt|"
     r"root_squash",
     "it becomes true only if the lab's **export facility** is different (which filesystem is exported with which "
     "options). It is set by `lab.json` and cloud-init, not by the harness"),
    ("file_perm",
     r"permit .*writ|deny .*read|cannot read|cannot be read|permission|"
     r"\bchmod\b|\bowner\b|\buid\b|\bgid\b|credentials that",
     "it becomes true only if the **permissions** of the lab fixtures are different (a file that can be written "
     "but not read, say). The export declaration of `lab.json` is the single source - the harness does not "
     "make fixtures"),
    ("clean_state",
     r"does not exist|no other locks|no existing delegation|no conflicting|"
     r"otherwise idle|no other (?:opens|clients)|freshly|unused",
     "it is a premise that requires **a clean prior state** (that name does not exist · there is no earlier lock)"),
    ("service_facility",
     r"service threads|nfsd threads|rpcbind|installed|configured|"
     r"SELinux|NetLabel|SOCKMAP|SK_MSG|sysctl|XFRM SA|IPsec SA",
     "it becomes true only if the server has that **facility** (the thread count, a registration, a kernel feature setting)"),
]


def premise_class(text):
    for cls, rules in (("a", A_RULES), ("c", C_RULES), ("d", D_RULES)):
        for kind, pat, why in rules:
            if re.search(pat, text, re.I):
                return cls, kind, why
    return ("b", "value_or_order",
            "it is the **value or order** of the requests we send, or the state those requests make - "
            "it can be written with the harness and the seed")


def jl(p):
    p = pathlib.Path(p)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def load(p):
    p = pathlib.Path(p)
    return json.loads(p.read_text()) if p.is_file() else None


def harness_facts(h):
    steps = h.get("steps") or []
    sent = []
    for s in steps:
        if s.get("action"):
            sent.append(("action", str(s.get("action"))))
            continue
        ops = [str(o.get("op") or "") for o in (s.get("ops") or [])]
        sent.append((str(s.get("prog") or ""), str(s.get("proc") or "")))
        sent += [(str(s.get("prog") or ""), o) for o in ops]
    return {
        "sent": sent,
        "conns": sorted({str(s.get("conn") or "") for s in steps if s.get("conn")}),
        "idents": [i.get("name") for i in (h.get("identity") or [])],
        "contend": len(h.get("contend") or []),
        "repeat_blocks": len(h.get("repeat_blocks") or []),
        "overlap": [i for i, s in enumerate(steps) if s.get("overlap")],
        "actions": sorted({str(s.get("action")) for s in steps if s.get("action")}),
        "oracle_kinds": sorted({str(o.get("kind") or "") for o in (h.get("oracle") or [])}),
        "deferred_wait_s": max([int(t.get("deferred_wait_s") or 0)
                                for t in (h.get("reach_targets") or [])] or [0]),
        "steps": len(steps),
    }


def trigger_cover(trig, f):
    out = []
    for i, st in enumerate(trig):
        prog = str(st.get("prog") or "").strip()
        proc = str(st.get("proc") or "").strip()
        what = f"{prog}:{proc}" if (prog or proc) else "(the transport layer)"
        if not proc or re.search(r"RST|FIN|reply|close|reset", proc, re.I) \
                or str(st.get("how") or "") != "rpc":
            ok = bool(f["actions"])
            out.append({"trigger": i, "what": what, "met": ok,
                        "how": f"the connection-action steps {f['actions'] or 'none'}"})
            continue
        key = proc.replace("NFSPROC3_", "").replace("NLMPROC4_", "")
        ok = any(key.lower() in (b or "").lower() or (b or "").lower() in key.lower()
                 for _a, b in f["sent"] if b)
        out.append({"trigger": i, "what": what, "met": ok,
                    "how": f"what the harness sent: "
                           + ", ".join(sorted({b for _a, b in f["sent"] if b})[:8])})
    return out


def line_hit(rd, cid, loc):
    tgz = rd / "3_test/gcov" / f"{cid}.tar.gz"
    fl, ln = (loc or {}).get("file"), (loc or {}).get("line")
    if not (tgz.is_file() and fl and ln):
        return None
    try:
        import gcov_calls
        gcov_calls.decode(str(tgz), [fl])
        L = (gcov_calls.LINES.get(fl) or {})
    except Exception as e:
        return {"file": fl, "line": ln, "error": f"{type(e).__name__}: {e}"}
    prev = None
    for k in range(int(ln) - 1, max(0, int(ln) - 61), -1):
        if (L.get(k) or {}).get("branches_pct"):
            prev = {"line": k, "count": L[k]["count"],
                    "branches_pct": L[k]["branches_pct"]}
            break
    rec = L.get(int(ln)) or {}
    return {"file": fl, "line": int(ln), "measured": int(ln) in L,
            "count": rec.get("count"), "branches_pct": rec.get("branches_pct") or [],
            "branch_before": prev}


def diagnose(rd, cid, lab):
    inb = load(rd / "1_llm/pool/inbox" / f"{cid}.json") or {}
    h = load(rd / "2_gen/harness" / f"{cid}.json")
    reach = load(rd / "3_test/reach" / f"{cid}.json")
    build = load(rd / "2_gen/out/build" / f"{cid}.json")
    offp = load(rd / "off_profile" / f"{cid}.json")
    fz = sorted((rd / "4_fuzz/fuzz").glob(f"{cid}.*.json")) \
        if (rd / "4_fuzz/fuzz").is_dir() else []
    fz = [load(p) for p in fz if not p.name.endswith(".jsonl")]
    hyp = inb.get("hypothesis") or {}
    f = harness_facts(h) if h else None

    prem = []
    for pc in hyp.get("preconditions") or []:
        txt = f"{pc.get('what') or ''} {pc.get('why') or ''}"
        cls, kind, why = premise_class(txt)
        met, how = None, "a machine cannot see it - for a person to look at"
        if f is None:
            how = "there is no harness"
        elif kind == "concurrency":
            met = bool(f["contend"] or f["repeat_blocks"] or f["overlap"])
            how = (f"contend={f['contend']} repeat_blocks={f['repeat_blocks']} "
                   f"overlap={f['overlap']}")
        elif kind == "expiry":
            met = f["deferred_wait_s"] > 0
            how = (f"deferred_wait_s={f['deferred_wait_s']} - the harness language has "
                   f"no waiting step")
        elif kind == "alloc_failure":
            met = "inject" in f["oracle_kinds"]
            how = f"the oracle strands {f['oracle_kinds']}"
        elif kind in ("packet_shape", "cpu_timing", "upper_server_role"):
            met = False
            how = f"the action vocabulary of the harness language: RPC steps + {f['actions'] or 'no connection action'}"
        elif kind == "file_perm":
            decl = (lab.get("export") or {}).get("modes") or {}
            met = bool(decl)
            how = f"the permission declaration of the export fixtures in lab.json: {decl or 'none'}"
        elif kind == "clean_state":
            met = True
            how = ("the state is reverted on every run - fx_reset (removing export entries and xattrs "
                   "that lab.json does not declare) · a new NFSv4 client verifier on every run "
                   "(a nonce) · S3's unlock_filesystem isolation")
        elif kind == "service_facility" and re.search(r"threads", txt, re.I):
            n = (lab.get("server") or {}).get("nfsd_threads")
            met = None if n is None else int(n) >= 2
            how = f"lab.json server.nfsd_threads={n}"
        prem.append({"what": pc.get("what"), "silent": bool(pc.get("silent")),
                     "cls": cls, "kind": kind, "why_cls": why,
                     "met": met, "how": how})

    s4r = s4_record(rd, cid, fz)
    cover = trigger_cover(hyp.get("trigger") or [], f) if f else []
    line = line_hit(rd, cid, hyp.get("location"))

    unmet = [p for p in prem
             if p["met"] is False
             or (p["met"] is None and (p["silent"] or p["cls"] in ("a", "d")))]
    order = {"a": 0, "d": 1, "c": 2, "b": 3}
    cat, why = None, None
    if s4r.get("not_run"):
        cat, why = "not_run", s4r["not_run"]
    elif offp:
        cat, why = "profile", f"outside the target profile - {offp.get('kind')}: {offp.get('why')}"
    elif h is None:
        cat = "b"
        why = ("there is no harness - the build refused it statically: "
               + str((build or {}).get("why"))[:300])
    elif reach is None:
        cat, why = "d", "there is no measurement record - S3 could not run (the lab or runner side)"
    elif reach.get("run") != "ok":
        cat = "d" if str(reach.get("run")) in ("measure_failed", "error") else "b"
        why = f"run={reach.get('run')} — {str(reach.get('gate_why'))[:200]}"
    elif not reach.get("drove_path"):
        cat = "b"
        why = (f"it did not drive the path - where it disagreed "
               f"{reach.get('first_mismatch')}")
    elif [c for c in cover if c["met"] is False]:
        cat = "b"
        bad = [c["what"] for c in cover if c["met"] is False]
        why = f"a trigger step that was declared is not in the harness: {bad}"
    elif line and line.get("measured") and line.get("count") == 0:
        hard = [p for p in unmet if p["cls"] in ("a", "d")]
        hard.sort(key=lambda p: order[p["cls"]])
        cat = hard[0]["cls"] if hard else "b"
        why = (f"the function was reached but **that line** ({line['file']}:{line['line']}) never "
               f"ran - the branch in front {line.get('branch_before')}"
               + (f" · the premise that blocks that place: {hard[0]['kind']} - "
                  f"{str(hard[0]['what'])[:160]}" if hard else ""))
    elif unmet:
        unmet.sort(key=lambda p: order[p["cls"]])
        cat = unmet[0]["cls"]
        why = (f"{unmet[0]['kind']}: {str(unmet[0]['what'])[:200]} — "
               f"{unmet[0]['why_cls']}")
    else:
        cat, why = s4_split(s4r, prem, hyp)

    return {
        "cand_id": cid,
        "at": datetime.datetime.now().astimezone().isoformat(),
        "category": cat,
        "why": why,
        "class": hyp.get("class"),
        "location": hyp.get("location"),
        "entered_s4": bool(fz),
        "s4": [{"kernel": x.get("kernel"), "verdict": x.get("verdict"),
                "mutations_run": (x.get("mutations") or {}).get("run"),
                "drove_path": (x.get("mutations") or {}).get("drove_path"),
                "time_budget_hit": x.get("time_budget_hit")} for x in fz if x],
        "s3": {k: reach.get(k) for k in (
            "run", "drove_path", "first_mismatch", "reach", "reached_n",
            "measurable_n", "missing", "gate", "gate_why")} if reach else None,
        "line": line,
        "s4_record": s4r,
        "harness": f,
        "premises": prem,
        "trigger_cover": cover,
        "unmet": [{"kind": p["kind"], "cls": p["cls"], "silent": p["silent"],
                   "what": p["what"]} for p in unmet],
        "off_profile": {"kind": offp.get("kind")} if offp else None,
        "_why": "**it is not a verdict.** It is the strand of 'why it did not reproduce' - it is not "
                "counted as acceptance. met=null is 'a machine cannot see it', not 'it is wrong'. "
                "A silent premise with met=null is counted as missing",
    }


def targets(rd):
    out = {}
    for p in sorted((rd / "4_fuzz/fuzz").glob("*.json")) \
            if (rd / "4_fuzz/fuzz").is_dir() else []:
        if p.name.endswith(".jsonl"):
            continue
        d = load(p) or {}
        if d.get("verdict") and d["verdict"] != "reported":
            out[d.get("cand_id") or p.stem.split(".")[0]] = "s4"
    for r in jl(rd / "3_test/gate/given_up.jsonl"):
        out.setdefault(r.get("cand_id"), "s3:" + str(r.get("kind")))
    out.pop(None, None)
    return out


TIME_KEYS = ("gap_ms", "\"repeat\"")


def s4_record(rd, cid, fz):
    out = {"pairs": [], "runs": 0, "drove": 0, "executions": 0,
           "budget_hit": False, "time_axis": 0, "mut_files": 0,
           "oracle_kinds": [], "oracle_fired": None,
           "_why": "these are facts read from the `mutations` and `oracle_runs` of the verdict file and from "
                   "the variant directories. `time_axis` is the number of variants the `g_time` axis made "
                   "(whether the timing premise was shaken)"}
    for x in fz:
        if not x:
            continue
        m = x.get("mutations") or {}
        out["pairs"].append({"kernel": x.get("kernel"), "verdict": x.get("verdict"),
                             "run": m.get("run"), "drove_path": m.get("drove_path"),
                             "seconds": m.get("seconds"),
                             "budget_hit": x.get("time_budget_hit")})
        out["runs"] += int(m.get("run") or 0)
        out["drove"] += int(m.get("drove_path") or 0)
        out["executions"] += int(m.get("executions") or 0)
        out["budget_hit"] = out["budget_hit"] or bool(x.get("time_budget_hit"))
        orc = x.get("oracle_runs") or {}
        for k in (orc.get("kinds") or []):
            if k not in out["oracle_kinds"]:
                out["oracle_kinds"].append(k)
        if orc.get("fired_any") is not None:
            out["oracle_fired"] = bool(out["oracle_fired"]) or orc["fired_any"] \
                if out["oracle_fired"] is not None else orc["fired_any"]
    try:
        import importlib.util as _iu
        _sp = _iu.spec_from_file_location(
            "_prov_d", ROOT / "2_LLM_Harness_Seed_Generator/bin/provenance.py")
        _m = _iu.module_from_spec(_sp)
        _sp.loader.exec_module(_m)
        _lab_now = _m.lab_version()
    except Exception:
        _lab_now = ""
    _h = rd / "2_gen/harness" / f"{cid}.json"
    _hsha = ("sha256:" + hashlib.sha256(_h.read_bytes()).hexdigest()[:16]
             if _h.is_file() else "")
    _old = []
    for x in fz:
        if not x:
            continue
        _st = x.get("_stamp") or {}
        if _lab_now and str(_st.get("lab_version") or "") not in ("", _lab_now):
            _old.append(f"{x.get('kernel')}: the lab is different "
                        f"({str(_st.get('lab_version'))[7:19]} → {_lab_now[7:19]})")
        elif _hsha and str(_st.get("harness_sha256") or "") not in ("", _hsha):
            _old.append(f"{x.get('kernel')}: the harness is different")
    if _old and len(_old) == len([x for x in fz if x]):
        out["not_run"] = ("it did not run in this pass - the verdict is not that of the present "
                          "facility (" + " · ".join(_old) + "). It is not 'not reproduced', "
                          "so no strand is assigned")
    for d in sorted((rd / "4_fuzz/mut").glob(f"{cid}.*")):
        for q in sorted(d.glob("[0-9]*/seed.json")) + sorted(d.glob("[0-9]*/what.json")):
            out["mut_files"] += 1
            try:
                t = q.read_text()
            except OSError:
                continue
            if any(k in t for k in TIME_KEYS):
                out["time_axis"] += 1
    return out


TIME_WORDS = ("concurren", "race", "simultane", "while ", "timing", "timeout",
              "expire", "grace", "delay", "sleep", "in parallel", "overlap")


def s4_split(s4r, prem, hyp):
    if s4r.get("oracle_kinds") and s4r.get("oracle_fired") is False:
        return ("oracle",
                f"S4 shook it {s4r['runs']} times and drove the path {s4r['drove']} times, but "
                f"**the oracle never fired once** ({s4r['oracle_kinds']}) - "
                f"that pair's 'not reproduced' is not a refutation. Fix the oracle and "
                f"measure again")
    if s4r.get("runs") and not s4r.get("drove"):
        return ("b",
                f"S4 shook it {s4r['runs']} times but **never drove the path once** - "
                f"the harness cannot push that place (S3 passed, so a variant broke the "
                f"path). It is regenerated")
    txt = " ".join(str(p.get("what") or "") for p in prem).lower() + " " + \
        " ".join(str(t.get("what") or "") for t in (hyp.get("trigger") or [])).lower()
    wants_time = any(w in txt for w in TIME_WORDS)
    if wants_time and not s4r.get("time_axis"):
        return ("axis",
                f"the premise is **timing or concurrency** but the variants that were shaken have no time axis "
                f"(0 time fields across {s4r['mut_files']} variants). Add an S4 mutation axis "
                f"and shake it again - `g_time` (the overlap ladder and `timing.gap_ms`) did not "
                f"attach to this harness shape")
    if s4r.get("budget_hit"):
        return ("budget",
                f"**the budget is used up** - it ran {s4r['runs']} variants (of which "
                f"{s4r['drove']} drove the path) and the time ended. It does not mean the hypothesis is "
                f"wrong. Raise the time or the variants and measure again")
    return ("unknown",
            f"every premise was written, the line was reached and the path was driven {s4r.get('drove')} times, yet "
            f"no report fired (variants {s4r.get('runs')}, the budget not used up) - "
            f"the hypothesis may be wrong. It is not put in a strand")


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--round", required=True)
    ap.add_argument("--only", default="")
    a = ap.parse_args(argv[1:])
    rd = pathlib.Path(a.round)
    lab = load(ROOT / "0_Pipeline_Preparation/lab.json") or {}
    tg = targets(rd)
    if a.only:
        want = {x.strip() for x in a.only.split(",") if x.strip()}
        tg = {k: tg.get(k, "only") for k in want}
    od = rd / "diag"
    od.mkdir(parents=True, exist_ok=True)
    recs = []
    for cid, src in sorted(tg.items()):
        r = diagnose(rd, cid, lab)
        r["entered_from"] = src
        (od / f"{cid}.json").write_text(
            json.dumps(r, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        recs.append(r)
    ACT = {"b": "regenerate", "a": "regenerate", "axis": "s4_axis",
           "oracle": "fix_oracle", "budget": "more_budget", "c": "s4_axis",
           "not_run": "rerun"}
    reg = [{"cand_id": r["cand_id"], "why": r["why"], "from": "diag",
            "category": r["category"], "action": ACT[r["category"]]}
           for r in recs if r["category"] in ACT]
    (od / "regenerate.jsonl").write_text(
        "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in reg
                if x["action"] == "regenerate"), encoding="utf-8")
    (od / "remeasure.jsonl").write_text(
        "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in reg
                if x["action"] != "regenerate"), encoding="utf-8")
    c4 = collections.Counter(r["category"] for r in recs if r["entered_from"] == "s4")
    c3 = collections.Counter(r["category"] for r in recs if r["entered_from"] != "s4")
    kind = collections.Counter(p["kind"] for r in recs for p in r["unmet"])
    (od / "summary.json").write_text(json.dumps({
        "at": datetime.datetime.now().astimezone().isoformat(),
        "round": rd.name, "n": len(recs),
        "s4_not_reproduced": dict(c4), "s3_given_up": dict(c3),
        "unmet_kinds": dict(kind),
        "by_category": {k: sorted(r["cand_id"] for r in recs if r["category"] == k)
                        for k in sorted({r["category"] for r in recs})},
        "regenerate": [x["cand_id"] for x in reg if x["action"] == "regenerate"],
        "remeasure": {a: [x["cand_id"] for x in reg if x["action"] == a]
                      for a in ("s4_axis", "fix_oracle", "more_budget", "rerun")},
        "_why": "the strands: a=it cannot be written in the harness language · b=it was written but did not reach (value or order) · "
                "c=it reached but the timing or concurrency fell short · d=the lab facility · "
                "profile=outside the target profile (not a failure) · unknown=it is in none of the four",
    }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{len(recs)} diagnoses -> {od}")
    print(f"  S4 not reproduced {sum(c4.values())}: {dict(c4)}")
    print(f"  S3 gave up {sum(c3.values())}: {dict(c3)}")
    print(f"  the kinds of missing premise: {dict(kind)}")
    print(f"  the feedback queue: {sum(1 for x in reg if x['action'] == 'regenerate')} "
          f"· to measure again: "
          + " · ".join(f"{a} {sum(1 for x in reg if x['action'] == a)}"
                       for a in ("s4_axis", "fix_oracle", "more_budget",
                                 "rerun")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
