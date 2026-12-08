#!/usr/bin/env python3
import datetime
import hashlib
import json
import time
import os
import pathlib
import re
import signal
import shutil
import subprocess
import sys
import threading
import queue

ROOT = pathlib.Path(__file__).resolve().parent
PREP = ROOT / "0_Pipeline_Preparation"
S1 = ROOT / "1_LLM_With_Static_Analyzer"
S2 = ROOT / "2_LLM_Harness_Seed_Generator"
S3 = ROOT / "3_LLM_Product_Testing"
S4 = ROOT / "4_Targeted_Fuzzing"
RUNS = pathlib.Path(os.environ.get("RUNS_DIR") or (ROOT / "runs"))

SELECT = os.environ.get("SELECT", "-")
PAR = os.environ.get("PAR", "8")
S1_PRIORITY_ORDER = os.environ.get("S1_PRIORITY_ORDER", "1")
S4_LIMIT = os.environ.get("S4_LIMIT", "400")
GRACE_WAIT = os.environ.get("GRACE_WAIT", "95")
MAX_RETRY = os.environ.get("MAX_RETRY", "4")

ENV = dict(os.environ)
ENV["PATH"] = str(pathlib.Path.home() / ".local/bin") + os.pathsep + ENV.get("PATH", "")
ENV["PAR"] = PAR
ENV["S1_PRIORITY_ORDER"] = S1_PRIORITY_ORDER
ENV["LABEL"] = "production"


def now():
    return datetime.datetime.now().astimezone().isoformat()


_LOGLK = threading.Lock()


def log(rd, msg):
    line = f"[{now()}] {msg}"
    with _LOGLK:
        print(line, flush=True)
        with (rd / "round.log").open("a") as f:
            f.write(line + "\n")


def jl(p):
    p = pathlib.Path(p)
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] \
        if p.is_file() else []


def resolve_round():
    RUNS.mkdir(exist_ok=True)
    ns = sorted(int(p.name.split("-")[1]) for p in RUNS.glob("round-*")
                if p.is_dir() and p.name.split("-")[-1].isdigit())
    for _k in reversed(ns):
        last = RUNS / f"round-{_k}"
        st = last / "round.json"
        if not st.is_file():
            print(f"-- round-{_k} has no round.json - it is not a round "
                  f"(treating it as leftovers and skipping it)")
            continue
        d = json.loads(st.read_text())
        if d.get("state") != "done":
            print(f"-- round {_k} did not finish - carrying on ({last})")
            return last
        break
    n = (ns[-1] + 1) if ns else 1
    if only_set():
        print("!! ONLY was given but it is about to make **a new round** (round-%d) - "
              "stopping. ONLY means 'measure only these candidates again'." % n)
        print("   check that the state in the round.json of the round to carry on is not "
              "'done' (changing state to 'running' carries that round on).")
        raise SystemExit(3)
    rd = RUNS / f"round-{n}"
    for sub in ("1_llm", "2_gen", "3_test", "4_fuzz", "unverifiable"):
        (rd / sub).mkdir(parents=True, exist_ok=True)
    (rd / "round.json").write_text(json.dumps({
        "round": n, "state": "running", "started": now(),
        "select": SELECT, "s1_priority_order": S1_PRIORITY_ORDER, "done": [],
        "_why": "with no argument it looks at the whole S0 scope each round. If state is not done, "
                "the next run carries this round on.",
    }, ensure_ascii=False, indent=1) + "\n")
    print(f"-- round {n} starting ({rd})")
    return rd


def state(rd):
    return json.loads((rd / "round.json").read_text())


def template_manifest(rd):
    p = pathlib.Path(rd) / "template/manifest.json"
    return json.loads(p.read_text()) if p.is_file() else {}


def next_template_inputs(rd):
    number = int(state(rd)["round"])
    if number == 1:
        return [], None
    prev = RUNS / f"round-{number - 1}"
    if not (prev / "round.json").is_file():
        raise SystemExit(f"round {number} has no previous round at {prev}")
    result_path = prev / "meta/result.json"
    if not result_path.is_file():
        print(f"-- building the post-round meta template from {prev.name}")
        rc = subprocess.run([sys.executable, ROOT / "bin/run_meta.py", prev]).returncode
        if rc != 0:
            raise SystemExit(f"the meta step for {prev} could not preserve a next template")
    result = json.loads(result_path.read_text())
    if result.get("status") != "applied":
        reasons = "; ".join(str(x) for x in result.get("reasons") or [])
        raise SystemExit(
            f"the meta step for {prev} stopped with {result.get('status')}; "
            f"the next round will not start: {reasons}")
    slots, focus = prev / "meta/next/slots.json", prev / "meta/next/focus.json"
    if not slots.is_file() or not focus.is_file():
        raise SystemExit(f"the completed meta result of {prev} has no next slots/focus")
    print(f"-- round {number} uses {prev.name}'s meta result: "
          f"{result.get('status')} {result.get('to_version')}")
    return ["--slots", str(slots), "--focus", str(focus)], result


def ensure_template(rd):
    out = pathlib.Path(rd) / "template"
    extra, meta_result = ([], None) if (out / "manifest.json").is_file() \
        else next_template_inputs(rd)
    p = subprocess.run(
        [sys.executable, S1 / "bin/triage_template.py", "prepare", out, *extra],
        capture_output=True, text=True,
    )
    if p.returncode:
        raise SystemExit(p.stdout + p.stderr)
    tm = template_manifest(rd)
    if meta_result and (tm.get("template_version") != meta_result.get("to_version")
                        or tm.get("template_hash") != meta_result.get("template_hash")):
        number = state(rd)["round"]
        raise SystemExit(
            f"the next template differs from round {number - 1}'s "
            f"checked meta result: version/hash {tm.get('template_version')} "
            f"{tm.get('template_hash')} != {meta_result.get('to_version')} "
            f"{meta_result.get('template_hash')}")
    d = state(rd)
    old = d.get("template_hash")
    if old and old != tm.get("template_hash"):
        raise SystemExit(
            f"round {d['round']} is fixed to template {old}, but {out} has "
            f"{tm.get('template_hash')}")
    if not old:
        d["template_version"] = tm["template_version"]
        d["template_hash"] = tm["template_hash"]
        if meta_result:
            d["template_source_round"] = d["round"] - 1
            d["meta_status"] = meta_result.get("status")
        (pathlib.Path(rd) / "round.json").write_text(
            json.dumps(d, ensure_ascii=False, indent=1) + "\n")
    ENV["S1_TEMPLATE_DIR"] = str(out)
    return tm


FREEZE_SKIP = ("closed.json",)
FREEZE_SKIP_PREFIX = ("meta/",)
FREEZE_LOGS = (".log", ".txt")


def _freeze_manifest(rd):
    out = {}
    for f in sorted(rd.rglob("*")):
        if not f.is_file():
            continue
        rel = str(f.relative_to(rd))
        if rel in FREEZE_SKIP or rel.startswith(FREEZE_SKIP_PREFIX):
            continue
        h = hashlib.sha256()
        with open(f, "rb") as fh:
            for b in iter(lambda: fh.read(1 << 20), b""):
                h.update(b)
        out[rel] = f"sha256:{h.hexdigest()[:16]} {f.stat().st_size}"
    return out


def freeze(rd):
    man = _freeze_manifest(rd)
    tm = template_manifest(rd)
    g = hashlib.sha256()
    for k in sorted(man):
        g.update(k.encode())
        g.update(man[k].encode())
    (rd / "closed.json").write_text(json.dumps({
        "_why": "the hash of every file at the moment it was closed. If the output changes after this, "
                "`run.py --check` reports it.",
        "closed_at": now(),
        "files": len(man),
        "digest": "sha256:" + g.hexdigest()[:16],
        "template_version": tm.get("template_version"),
        "template_hash": tm.get("template_hash"),
        "manifest": man,
    }, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
    print(f"-- closed round {state(rd)['round']} - {len(man)} files, "
          f"digest sha256:{g.hexdigest()[:16]}")
    return g.hexdigest()[:16]


def closed_drift(rd):
    p = rd / "closed.json"
    if not p.is_file():
        return None
    closed = json.loads(p.read_text())
    old = closed["manifest"]
    cur = _freeze_manifest(rd)
    old_template = closed.get("template_hash")
    new_template = template_manifest(rd).get("template_hash")
    def _log(k):
        return k.endswith(FREEZE_LOGS)

    added = sorted(set(cur) - set(old))
    gone = sorted(set(old) - set(cur))
    changed = sorted(k for k in set(old) & set(cur) if old[k] != cur[k])
    return {
        "added": [k for k in added if not _log(k)],
        "removed": [k for k in gone if not _log(k)],
        "changed": [k for k in changed if not _log(k)],
        "log_added": [k for k in added if _log(k)],
        "log_changed": [k for k in changed if _log(k)],
        "template_hash_changed": bool(old_template and old_template != new_template),
        "template_hash_then": old_template,
        "template_hash_now": new_template,
        "closed_at": closed["closed_at"],
    }


def mark(rd, step, **extra):
    d = state(rd)
    if step not in d["done"]:
        d["done"].append(step)
    d.update(extra)
    d["updated"] = now()
    (rd / "round.json").write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n")


def is_done(rd, step):
    return step in state(rd).get("done", [])


def sh(rd, args, cwd=None, env=None, check=True, quiet=False, logfile=None,
       timeout=None):
    e = dict(ENV)
    e.setdefault("TOKENS", str(rd / "tokens.jsonl"))
    e.update(env or {})
    log(rd, "$ " + " ".join(str(a) for a in args)
        + (f"   → {pathlib.Path(logfile).name}" if logfile else ""))
    with pathlib.Path(logfile or (rd / "round.log")).open("a", buffering=1) as f:
        p = subprocess.Popen([str(a) for a in args], cwd=str(cwd or ROOT), env=e,
                             stdout=f, stderr=subprocess.STDOUT, text=True,
                             start_new_session=True)
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            log(rd, f"!! it went over {timeout} s (twice the budget) - bringing that pair down. "
                    f"It cannot write a result, so no new pair comes up either")
            for _sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(os.getpgid(p.pid), _sig)
                except (ProcessLookupError, PermissionError, OSError):
                    break
                try:
                    p.wait(timeout=15)
                    break
                except subprocess.TimeoutExpired:
                    continue
            rc = 124
    if check and rc != 0:
        log(rd, f"!! exit {rc}")
    return rc, ""


def run_s1(rd):
    out = rd / "1_llm"
    ENV["CID_PREFIX"] = f"r{state(rd)['round']}-"
    log(rd, "bringing the lab down during S1 - S1 does not use the lab and that memory is needed "
            "for the concurrent LLM calls (S3 brings gcov up again)")
    lab(rd, "down", "all", quiet=True)
    log(rd, f"S1 - hunting candidates (the selector {SELECT!r}, {PAR} concurrent calls)")
    rc, _ = sh(rd, ["bash", S1 / "bin/run_s1.sh", out, SELECT, "production"])
    if rc != 0:
        log(rd, "S1 did not get to the end - running it again carries it on")
        return False
    rc, _ = sh(rd, [sys.executable, ROOT / "bin/template_diff.py", rd])
    if rc != 0:
        log(rd, "the triage template application check failed - S1 is not marked done")
        return False
    src = out / "pool/unverifiable.jsonl"
    if src.is_file():
        shutil.copyfile(src, rd / "unverifiable/unverifiable.jsonl")
    mark(rd, "s1")
    return True


def only_set():
    v = (os.environ.get("ONLY") or "").strip()
    if not v:
        return None
    if v.startswith("@"):
        try:
            v = pathlib.Path(v[1:]).read_text()
        except OSError:
            return None
    ids = {x.strip() for x in v.replace(",", " ").split() if x.strip()}
    return ids or None


def for_s2(rd):
    return rd / "1_llm/pool/export/for_s2.jsonl"


def count(pat_dir, pat="*.json"):
    d = pathlib.Path(pat_dir)
    return len(list(d.glob(pat))) if d.is_dir() else 0


CAND_RE = re.compile(r"^(?:[A-Za-z0-9]+-)?c\d+\.json$")


def cand_files(d):
    d = pathlib.Path(d)
    return sorted((p for p in d.glob("*.json") if CAND_RE.match(p.name)),
                  key=lambda p: p.name) if d.is_dir() else []


def s2_build(rd, src, answers):
    gen = rd / "2_gen"
    sh(rd, ["python3", S2 / "bin/build_harness.py", src, answers, gen],
       cwd=S2, check=False)
    sh(rd, ["python3", S2 / "bin/preflight_requests.py", gen],
       cwd=S2, check=False)
    errors = sorted((gen / "out/pipeline_error").glob("*.json"))
    if errors:
        log(rd, f"  !! S2 pipeline errors {len(errors)}: {[p.stem for p in errors[:12]]}")
        log(rd, f"     these are builder crashes, not static refusals; see {gen / 'out/pipeline_error'}")
        return False
    return True


def run_s2(rd):
    gen = rd / "2_gen"
    (gen / "out").mkdir(parents=True, exist_ok=True)
    src = for_s2(rd)
    n = len(jl(src))
    (gen / "s2_input.json").write_text(json.dumps(
        {"n": n, "at": datetime.datetime.now().astimezone().isoformat(),
         "src": str(src),
         "_why": "the number of candidates S2 really received. The funnel's 'candidates S1 sent down' is "
                 "this number, and the current row count of for_s2 is 'the ready ones left for the next run'"},
        ensure_ascii=False, indent=1) + chr(10))
    log(rd, f"S2 - the harnesses and seeds ({n})")
    if n == 0:
        log(rd, "no candidate came down - skipping S2")
        mark(rd, "s2")
        return True
    _xd = S2 / "out/xdr"
    _want = ("mount1", "nfs3", "nfs4", "nfs4_ops", "nlm")

    def _tables_ok():
        return all((_xd / f"{n}.json").is_file() for n in _want)
    if not _tables_ok():
        log(rd, "  S2 - the wire format tables fall short - make them with bin/gen_tables.sh")
        sh(rd, ["bash", S2 / "bin/gen_tables.sh"], cwd=S2, check=False)
    if not _tables_ok():
        raise SystemExit(
            "the wire format tables fall short "
            "(2_LLM_Harness_Seed_Generator/out/xdr: %s all have to be there). "
            % ", ".join(n + ".json" for n in _want) +
            "bin/gen_tables.sh makes them - it needs the xdrgen of the kernel tree and the "
            "lark and interegular of the venv (see the README).")
    sh(rd, ["python3", S2 / "bin/gen_prompts.py", src, gen / "out/gen_prompts"],
       cwd=S2)
    sh(rd, ["bash", S2 / "bin/run_gen.sh", gen / "out/gen_prompts", gen / "out/gen"],
       cwd=S2, check=False,
       env={"PREFLIGHT_CMD": f"bash {S2}/bin/preflight_build.sh",
            "SRC_FOR_S2": str(src)})
    if (gen / "out/gen/HALT.json").is_file():
        log(rd, " !! - the generation preflight stopped. "
                "Fix the reason in `2_gen/out/gen/HALT.json`, remove that file and "
                "start it again - the other calls were not started")
        return False
    if not s2_build(rd, src, gen / "out/gen"):
        return False
    np = count(gen / "out/gen_prompts", "*.md")
    ng = len(cand_files(gen / "out/gen"))
    nh = count(gen / "harness")
    nb = count(gen / "out/build")
    ne = count(gen / "out/pipeline_error")
    log(rd, f"  prompts {np} -> LLM output {ng} -> harnesses {nh} "
            f"(statically refused {nb}, pipeline errors {ne})")
    if np and ng == 0:
        log(rd, "  !! there are 0 LLM outputs - the codex calls were wiped out. "
                "Running the same command again carries it on "
                f"(the failure reasons are in {gen / 'out/gen/failures.jsonl'})")
        return False
    if np and nh == 0 and nb == 0:
        log(rd, "  !! there are 0 harnesses and no record of a static refusal either - it quietly "
                "made nothing. Stopping")
        return False
    mark(rd, "s2")
    return True


def s2_fix_rejected(rd, src, rounds=None):
    gen = rd / "2_gen"
    cap = int(os.environ.get("BREJ_MAX", "3") if rounds is None else rounds)
    fixed, tried = [], {}
    for r in range(1, cap + 1):
        bad = sorted(p.stem for p in (gen / "out/build").glob("*.json")
                     if (gen / "out/gen" / f"{p.stem}.json").is_file()
                     and not (gen / "harness" / f"{p.stem}.json").is_file())
        if not bad:
            break
        log(rd, f"  S2 - sending the {len(bad)} static refusals back **as one batch** "
                f"({r}/{cap} rounds). A refusal spends no measurement budget")
        d = gen / "out/gen_rebuild" / str(r)
        (d / "in").mkdir(parents=True, exist_ok=True)
        n = 0
        for cid in bad:
            p = d / "in" / f"{cid}.md"
            rc = sh(rd, ["python3", S3 / "bin/retry_prompt.py", cid,
                         "--out", p],
                    env={"GEN": str(gen), "OUT": str(rd / "3_test")},
                    check=False, quiet=True)[0]
            if rc == 0 and p.is_file():
                n += 1
                tried[cid] = tried.get(cid, 0) + 1
        if not n:
            log(rd, "    there is no candidate a feedback prompt can be made for - stopping")
            break
        sh(rd, ["bash", S2 / "bin/run_gen.sh", d / "in", d], cwd=S2, check=False,
           env={"PREFLIGHT_CMD": f"bash {S2}/bin/preflight_build.sh",
            "SRC_FOR_S2": str(src)})
        got = 0
        for cid in bad:
            q = d / f"{cid}.json"
            if q.is_file() and q.stat().st_size:
                shutil.copyfile(q, gen / "out/gen" / f"{cid}.json")
                got += 1
        log(rd, f"    answers {got}/{n} - building again")
        if not s2_build(rd, src, gen / "out/gen"):
            return -1
        still = [c for c in bad
                 if not (gen / "harness" / f"{c}.json").is_file()]
        fixed = [c for c in bad if c not in still]
        log(rd, f"    candidates with a harness now {len(fixed)} · still refused {len(still)}")
    return len(fixed)


def s2_second_sample(rd, src):
    gen = rd / "2_gen"
    ids = sorted({r["cand_id"] for r in jl(gen / "parked/parked.jsonl")
                  if r.get("why") == "s2_says_no_oracle"})
    sd = gen / "out/gen_sample2"
    todo = [c for c in ids if not (sd / f"{c}.json").is_file()]
    if not todo:
        return 0
    (sd / "in").mkdir(parents=True, exist_ok=True)
    n = 0
    for c in todo:
        p = gen / "out/gen_prompts" / f"{c}.md"
        if p.is_file():
            shutil.copyfile(p, sd / "in" / f"{c}.md")
            n += 1
    if not n:
        return 0
    log(rd, f" S2 taking **a second sample** for the {n} with 'no oracle'")
    sh(rd, ["bash", S2 / "bin/run_gen.sh", sd / "in", sd], cwd=S2, check=False,
       env={"EFFORT": "xhigh",
            "PREFLIGHT_CMD": f"bash {S2}/bin/preflight_build.sh",
            "SRC_FOR_S2": str(src)})
    used = []
    for c in todo:
        q = sd / f"{c}.json"
        if not q.is_file():
            continue
        try:
            k = str(((json.loads(q.read_text()).get("oracle") or {})
                     .get("kind") or "")).lower()
        except Exception:
            continue
        if k and k != "none":
            shutil.copyfile(q, gen / "out/gen" / f"{c}.json")
            (gen / "out/gen/s2_answer" / f"{c}.json").unlink(missing_ok=True)
            used.append(c)
    if used:
        log(rd, f"  an oracle came out of the second sample for {len(used)}: "
                f"{used[:12]}{' ...' if len(used) > 12 else ''} - building again")
        if not s2_build(rd, src, gen / "out/gen"):
            return -1
    else:
        log(rd, "  the second sample is 'none' everywhere too - leaving them held back")
    return len(used)


def built(rd):
    d = rd / "2_gen/harness"
    return sorted(p.stem for p in d.glob("*.json")) if d.is_dir() else []


_P2 = {}


def _s2prov():
    if "m" not in _P2:
        import importlib.util
        q = S2 / "bin/provenance.py"
        spec = importlib.util.spec_from_file_location("_p2_run", q)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _P2["m"] = m
    return _P2["m"]


def attempt_stamp(rd, cid):
    try:
        return _s2prov().attempt_stamp(rd / "2_gen/out/gen" / f"{cid}.json")
    except Exception:
        return None


def logged_stamp(rows):
    for r in reversed(list(rows or [])):
        if not isinstance(r, dict):
            continue
        if r.get("gate") in ("error", "restamped"):
            continue
        return r.get("stamp")
    return None


def s3_fresh(rd, cid):
    g = rd / "3_test/gate" / f"{cid}.jsonl"
    if not (rd / "3_test/reach" / f"{cid}.json").is_file() or not g.is_file():
        return False
    return logged_stamp(jl(g)) == attempt_stamp(rd, cid)


def diag_regen(rd):
    return {r.get("cand_id") for r in jl(rd / "diag/regenerate.jsonl")
            if r.get("cand_id")}


def s3_candidates(rd):
    cs = set(built(rd))
    bd = rd / "2_gen/out/build"
    if bd.is_dir():
        cs |= {p.stem for p in bd.glob("*.json")}
    return sorted(cs)


def s3_one(rd, cid, worker=0):
    return sh(rd, ["bash", S3 / "bin/gate.sh", cid],
              env={"GEN": str(rd / "2_gen"), "OUT": str(rd / "3_test"),
                   "FOR_S2": str(for_s2(rd)), "MAX": MAX_RETRY,
                   "LAB_WORKER": str(worker)}, check=False)[0]


def run_s3(rd):
    lab_up(rd, ["gcov"])
    cs = s3_candidates(rd)
    _only = only_set()
    if _only:
        _skip = [c for c in cs if c not in _only]
        cs = [c for c in cs if c in _only]
        log(rd, f"  ONLY - narrowed S3 to {len(cs)} (left out {len(_skip)}). "
                f": only the candidates it affects run again")
    _rg = diag_regen(rd)
    log(rd, f"S3 - the reach measurement + the feedback ({len(cs)}"
            + (f", of which {len(_rg & set(cs))} the diagnosis said to send back" if _rg else "")
            + ")")
    _stale, todo = 0, []
    for cid in cs:
        if cid not in _rg and s3_fresh(rd, cid):
            continue
        _r = rd / "3_test/reach" / f"{cid}.json"
        if cid not in _rg and _r.is_file():
            _sd = rd / "3_test/reach/stale-stamp"
            _sd.mkdir(parents=True, exist_ok=True)
            _r.replace(_sd / f"{cid}.{now().replace(':', '')}.json")
            _stale += 1
        todo.append(cid)

    workers = lab_workers("gcov")[:3]
    workq, stop, failures = queue.Queue(), threading.Event(), {}
    for cid in todo:
        workq.put(cid)
    wlog = rd / "3_test/workers.jsonl"
    wlog.parent.mkdir(parents=True, exist_ok=True)

    def note(worker, cid, event, **extra):
        row = {"at": now(), "worker": worker, "cand_id": cid,
               "event": event, **extra}
        with _LOGLK:
            with wlog.open("a") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def worker_loop(w):
        wi = w["i"]
        while not stop.is_set():
            try:
                cid = workq.get_nowait()
            except queue.Empty:
                return
            note(wi, cid, "start")
            rc = s3_one(rd, cid, wi)
            note(wi, cid, "end", rc=rc)
            if rc == 75:
                failures[cid] = failures.get(cid, 0) + 1
                note(wi, cid, "lab_retry", count=failures[cid])
                if failures[cid] >= 3 or lab_worker(rd, "recycle", "gcov", wi, quiet=True) != 0:
                    stop.set()
                else:
                    workq.put(cid)
            workq.task_done()

    threads = [threading.Thread(target=worker_loop, args=(w,),
                                name=f"s3-gcov-{w['i']}") for w in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if stop.is_set():
        log(rd, "!! an S3 gcov worker stayed unhealthy after retries. The affected candidate "
                "did not spend an attempt and remains resumable.")
        return False
    if _stale:
        log(rd, f"  moved the {_stale} reach transcripts of old inputs into 3_test/reach/stale-stamp/ "
                f"and measured again (the builder, the lab or the S2 answer changed after them)")
    feedback(rd, "s3", rd / "3_test/reach")
    _reach = [json.loads(p.read_text()) for p in (rd / "3_test/reach").glob("*.json")]
    _bg_n = sum(1 for r in _reach if (r.get("background_order") or {}).get("passed"))
    log(rd, f"  no-traffic expected-order accidental matches {_bg_n}/{len(_reach)} "
            f"({(_bg_n / len(_reach)) if _reach else 0:.3f})")
    mark(rd, "s3")
    log(rd, "bringing the gcov lab down - S4 does not use coverage and "
            "the two KASAN labs need the memory")
    lab(rd, "down", "gcov", quiet=True)
    return True


def feedback(rd, kind, src):
    if not pathlib.Path(src).is_dir():
        return
    sh(rd, ["python3", S1 / "bin/pool.py", "--pool", rd / "1_llm/pool",
            "verdict", src, "--kind", kind, "--by", f"round-{state(rd)['round']}"],
       cwd=S1, check=False, quiet=True)
    sh(rd, ["python3", S1 / "bin/pool.py", "--pool", rd / "1_llm/pool", "fold"],
       cwd=S1, check=False, quiet=True)


def s4_limits(rd, cid):
    p = rd / "2_gen/harness" / f"{cid}.json"
    if not p.is_file():
        return []
    try:
        return (json.loads(p.read_text()) or {}).get("limits") or []
    except Exception:
        return []


def s3_discarded(rd):
    out = set()
    for r in jl(rd / "3_test/gate/given_up.jsonl"):
        cid = r.get("cand_id")
        if r.get("kind") not in ("DISCARD", "discard") or not cid:
            continue
        if logged_stamp(r.get("attempts")) != attempt_stamp(rd, cid):
            continue
        out.add(cid)
    return out


def s4_harness_sha(rd, cid):
    p = rd / "2_gen/harness" / f"{cid}.json"
    try:
        return "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def reach_hit(r):
    return [t.get("fn") for t in (r.get("targets") or [])
            if isinstance(t, dict) and t.get("reached")]


def s3_has_s4_signal(r):
    return bool(r.get("strong_signal") or r.get("line_passed") or reach_hit(r))


def harness_prov_stale(rd, cid):
    p = rd / "2_gen/harness" / f"{cid}.json"
    if not p.is_file():
        return "there is no harness file"
    try:
        import importlib.util
        sp = importlib.util.spec_from_file_location(
            "_p2prov", str(S2 / "bin/provenance.py"))
        m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
        cur = m.builder_id()
        was = ((json.loads(p.read_text()).get("run") or {}).get("s2_builder"))
    except Exception:
        return ""
    if was and cur and was != cur:
        return f"the harness's s2_builder is {str(was)[:23]} and it is now {str(cur)[:23]}"
    return ""


def kerns_of(r):
    return [k for k in (r.get("oracle_kernel_needed") or []) if lab_enabled(k)]


def recheck_producer(r):
    if r.get("producer"):
        return r["producer"]
    if r.get("kind") == "relocate":
        return "pool_relocate"
    if "in-scope report the lab produced" in str(r.get("basis") or ""):
        return "s4_lab_fixture"
    return "s4_background"


def recheck_merge(path, producer, rows):
    keep = []
    if path.is_file():
        for ln in path.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            try:
                r = json.loads(ln)
            except ValueError:
                continue
            if recheck_producer(r) != producer:
                keep.append(r)
    for r in rows:
        r["producer"] = producer
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n"
                            for r in keep + list(rows)), encoding="utf-8")
    return len(keep)


def cand_files_of(rd):
    out = {}
    p = rd / "1_llm/pool/candidates.jsonl"
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        out[str(r.get("cand_id"))] = ((r.get("location") or {}).get("file") or "")
    return out


def scope_ok(f):
    try:
        import importlib.util
        sp = importlib.util.spec_from_file_location(
            "_scopelib_run", str(PREP / "bin" / "scopelib.py"))
        m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
        return bool(m.ok(str(PREP), str(f or "")))
    except Exception:
        return True


def s4_targets(rd):
    out, skipped, admitted = [], [], []
    disc = s3_discarded(rd)
    _cf = cand_files_of(rd)
    _oos = {c for c, f in _cf.items() if not scope_ok(f)}
    d = rd / "3_test/reach"
    for p in sorted(d.glob("*.json")) if d.is_dir() else []:
        r = json.loads(p.read_text())
        if r.get("cand_id") in _oos:
            skipped.append({"cand_id": r.get("cand_id"), "gate": r.get("gate"),
                            "kernels": kerns_of(r), "queue": "out_of_scope",
                            "why": "the location is outside the S0 scope - it is not "
                                   "shaken. The output is moved to _out_of_scope/",
                            "gate_why": ""})
            continue
        kerns = r.get("oracle_kernel_needed") or []
        off = [k for k in kerns if not lab_enabled(k)]
        kerns = [k for k in kerns if lab_enabled(k)]
        if not kerns and not off:
            skipped.append({"cand_id": r.get("cand_id"), "gate": r.get("gate"),
                            "kernels": [],
                            "queue": "s2",
                            "why": "the oracle prefix routes to no kernel - "
                                   "it is a candidate S2 should have filtered out as parked",
                            "gate_why": ""})
        if off:
            skipped.append({"cand_id": r.get("cand_id"), "gate": r.get("gate"),
                            "kernels": off,
                            "queue": "labcheck",
                            "why": "that kernel is off this round (lab.json "
                                   "enabled=false) - **it is held back.** It was not shaken, so "
                                   "it is not 'no report'",
                            "gate_why": ""})
        if not kerns:
            continue
        if not (rd / "2_gen/harness" / f"{r['cand_id']}.json").is_file():
            skipped.append({"cand_id": r.get("cand_id"), "gate": r.get("gate"),
                            "kernels": kerns,
                            "queue": "s2",
                            "why": "there is no harness file (it was removed by a build refusal "
                                   "during an S3 regeneration) - with no input to run, that pair's "
                                   "'not reproduced' would be false",
                            "gate_why": str(r.get("gate_why") or "")[:300]})
            continue
        gate = r.get("gate")
        if gate not in ("pass", "order_unconfirmed"):
            skipped.append({"cand_id": r.get("cand_id"), "gate": gate,
                            "kernels": kerns,
                            "queue": "diag",
                            "why": "S4 accepts only S3 pass or a best request that reached L4 with order_unconfirmed",
                            "gate_why": str(r.get("gate_why") or "")[:300]})
            continue
        reach = "full"
        _h4 = s4_harness_sha(rd, r["cand_id"])
        _hr = (r.get("_stamp") or {}).get("harness_sha256")
        if _h4 and _hr and _h4 != _hr:
            skipped.append({"cand_id": r.get("cand_id"), "gate": gate,
                            "kernels": kerns,
                            "queue": ("s2" if harness_prov_stale(rd, r["cand_id"])
                                      else "s3_remeasure"),
                            "why": f"no measurement - the harness S4 would run ({_h4}) differs from the "
                                   f"harness that measurement measured ({_hr}). That pair's "
                                   f"'not reproduced' cannot speak about the reach - measuring S3 "
                                   f"again brings it in"
                                   + (f" - **but the harness stamp is stale**: "
                                      f"{harness_prov_stale(rd, r['cand_id'])}. "
                                      f"gate.sh refuses the measurement, so S2 comes "
                                      f"first"
                                      if harness_prov_stale(rd, r["cand_id"])
                                      else ""),
                            "gate_why": str(r.get("gate_why") or "")[:300]})
            continue
        _hit = reach_hit(r)
        if not s3_has_s4_signal(r):
            skipped.append({"cand_id": r.get("cand_id"), "gate": gate,
                            "kernels": kerns,
                            "queue": "diag",
                            "why": "not reached - in the measurement of the same harness not one "
                                   "target function ran. Shaking it does not reach that function, "
                                   "so 'not reproduced' is not a verdict "
                                   "",
                            "gate_why": str(r.get("gate_why") or "")[:300]})
            continue
        for k in kerns:
            out.append((r["cand_id"], k, reach))
    _seen = {r for r in (json.loads(p.read_text()).get("cand_id")
                         for p in (sorted(d.glob("*.json")) if d.is_dir() else []))
             if r}
    for _c in sorted(set(built(rd)) - _seen):
        skipped.append({"cand_id": _c, "gate": "", "kernels": [],
                        "queue": ("s2" if harness_prov_stale(rd, _c)
                                  else "s3_remeasure"),
                        "why": "there is no S3 measurement record (3_test/reach/<candidate>.json) - "
                               "there is no input to run. The harness is there, so measuring S3 "
                               "again brings it in",
                        "gate_why": ""})
    return out, skipped, admitted


def s4_reported_sigs(rd):
    sigs = {}
    d = rd / "4_fuzz/fuzz"
    for p in sorted(d.glob("*.json")) if d.is_dir() else []:
        try:
            r = json.loads(p.read_text())
        except Exception:
            continue
        if r.get("verdict") != "reported":
            continue
        for rep in r.get("target_reports") or []:
            for fn in rep.get("target_hit") or []:
                sigs.setdefault(r.get("kernel"), set()).add(fn)
    return sigs


def s4_sig_seen(rd, cid, kern, sigs):
    fns = sigs.get(kern) or set()
    if not fns:
        return False
    try:
        r = json.loads((rd / "3_test/reach" / f"{cid}.json").read_text())
    except Exception:
        return False
    return bool({t.get("fn") for t in (r.get("targets") or [])} & fns)


def lab_workers(kern):
    try:
        d = json.loads((ROOT / "0_Pipeline_Preparation/lab.json").read_text())
        k = (d.get("kernels") or {}).get(kern) or {}
        ws = k.get("workers")
        if ws:
            return [{"i": i, "tag": w.get("tag", kern)} for i, w in enumerate(ws)]
    except Exception:
        pass
    return [{"i": 0, "tag": kern}]


def lab_enabled(kern):
    try:
        d = json.loads((PREP / "lab.json").read_text())
        return bool(((d.get("kernels") or {}).get(kern) or {}).get("enabled", True))
    except Exception:
        return True


def lab(rd, act, which, quiet=False):
    return sh(rd, ["bash", PREP / "vm/run-lab.sh", act, which],
              cwd=PREP / "vm", check=False, quiet=quiet)[0]


def lab_worker(rd, act, which, worker, quiet=False):
    return sh(rd, ["bash", PREP / "vm/run-lab.sh", act, which],
              cwd=PREP / "vm", env={"LAB_WORKER_ONLY": str(worker)},
              check=False, quiet=quiet)[0]


def lab_up(rd, kerns):
    up = [k for k in kerns if lab(rd, "up", k, quiet=True) == 0]
    if up and GRACE_WAIT:
        log(rd, f"  the labs {','.join(up)} - waiting {GRACE_WAIT} s until grace ends")
        time.sleep(int(GRACE_WAIT))
    return up


_REMEAS = {}


def remeasure(rd):
    if rd not in _REMEAS:
        out = {}
        for r in jl(rd / "diag/remeasure.jsonl"):
            if r.get("cand_id"):
                out[r["cand_id"]] = r.get("action") or "more_budget"
        _REMEAS[rd] = out
    return _REMEAS[rd]


S4_BUDGET_MUL = float(os.environ.get("S4_BUDGET_MUL", "2"))


def s4_budget_default():
    try:
        m = re.search(r'^CANDIDATE_LIMIT_S="\$\{CANDIDATE_LIMIT_S:-([0-9]+)\}"',
                      (S4 / "bin/fuzz.sh").read_text(), re.M)
    except OSError:
        return None
    return m.group(1) if m else None


def s4_budget(val, mul, default=None):
    v = val if val is not None else default
    try:
        base = float(str(v).strip())
    except (TypeError, ValueError):
        return v
    try:
        m = float(str(mul).strip())
    except (TypeError, ValueError):
        return v
    if not (m > 0):
        return v
    return max(1, int(base * m))


def s4_outer_timeout(candidate_seconds, confirm_seconds=900):
    try:
        return int(float(str(candidate_seconds).strip())) + int(confirm_seconds) + 120
    except (TypeError, ValueError):
        return None


def s4_one(rd, cid, kern, limit=None, rng_seed="0", logfile=None, worker=0,
           reach="full"):
    _env2 = {}
    _seconds = os.environ.get("CANDIDATE_LIMIT_S") or s4_budget_default() or "900"
    _confirm = int(os.environ.get("CONFIRM_LIMIT_S") or 900)
    _to = s4_outer_timeout(_seconds, _confirm)
    return sh(rd, ["bash", S4 / "bin/fuzz.sh", cid, kern],
              env={"GEN": str(rd / "2_gen"), "TEST": str(rd / "3_test"),
                   "OUT": str(rd / "4_fuzz"), "LIMIT": str(limit or S4_LIMIT),
                   "ROUND_DIR": str(rd),
                   "RNG_SEED": str(rng_seed), "CANDIDATE_LIMIT_S": str(_seconds),
                   "CONFIRM_LIMIT_S": str(_confirm), **_env2,
                   "LAB_WORKER": str(worker)},
              check=False, logfile=logfile, timeout=_to)[0]


def lab_phase(kern):
    try:
        d = json.loads((PREP / "lab.json").read_text())
        return int(((d.get("kernels") or {}).get(kern) or {}).get("lab_phase", 1))
    except Exception:
        return 1


HOST_RESERVE_MB = int(os.environ.get("HOST_RESERVE_MB") or 2048)


def host_mb():
    try:
        for l in pathlib.Path("/proc/meminfo").read_text().splitlines():
            if l.startswith("MemTotal:"):
                return int(l.split()[1]) // 1024
    except Exception:
        pass
    return 0


def lab_mb(kern):
    try:
        d = json.loads((PREP / "lab.json").read_text())
        k = (d.get("kernels") or {}).get(kern) or {}
        ws = k.get("workers") or [k]
        return (int(k.get("srv_mem_mb") or 6144)
                + int(k.get("cli_mem_mb") or 1536)) * len(ws)
    except Exception:
        return 1 << 20


def lab_fit(free_mb, kerns):
    out, left = [], free_mb
    for k in kerns:
        n = lab_mb(k)
        if n <= left:
            out.append(k)
            left -= n
    return out


def run_lanes(rd, lanes, failed):
    def _fold(k, c, tag, e):
        log(rd, f"  !! the lane {tag} stopped on an exception: {type(e).__name__}: {e}")
        for c2, _r2 in c:
            if not (rd / "4_fuzz/fuzz" / f"{c2}.{k}.json").is_file():
                s4_result(rd, c2, k, "unjudged",
                          f"the lane stopped on an exception - a run failure "
                          f"({type(e).__name__}: {str(e)[:120]})")

    if len(lanes) > 1 and os.environ.get("S4_SERIAL") != "1":
        log(rd, f"  running {len(lanes)} lanes at the same time - "
                + " · ".join(f"{k}/w{wi}({tag}) {len(c)} pairs"
                             for k, wi, tag, c in lanes)
                + ". Inside one lab they run one after another. The progress is in 4_fuzz/s4.<lab>.log")

        def _lane(k, c, wi, tag):
            try:
                s4_chain(rd, k, c, failed, wi, tag)
            except Exception as e:
                _fold(k, c, tag, e)

        th = [threading.Thread(target=_lane, args=(k, c, wi, tag), name=f"s4-{tag}")
              for k, wi, tag, c in lanes]
        for t in th:
            t.start()
        for t in th:
            t.join()
        return
    for k, wi, tag, c in lanes:
        try:
            s4_chain(rd, k, c, failed, wi, tag)
        except Exception as e:
            _fold(k, c, tag, e)


def fixture_polluted(rd, cid, kern):
    b = rd / "4_fuzz/fuzz/dmesg" / f"{cid}.{kern}.baseline.class.json"
    if b.is_file():
        try:
            c = (json.loads(b.read_text()) or {}).get("counts") or {}
        except (OSError, ValueError):
            c = {}
        if int(c.get("target") or 0) + int(c.get("in_scope") or 0) > 0:
            return (f"the baseline had "
                    f"{int(c.get('target') or 0) + int(c.get('in_scope') or 0)} in-scope defect "
                    f"reports - it was measured from a polluted starting state")
    v = rd / "4_fuzz/fuzz" / f"{cid}.{kern}.json"
    if v.is_file():
        try:
            fr = (json.loads(v.read_text()) or {}).get("fixture_reports") or []
        except (OSError, ValueError):
            fr = []
        if fr:
            return f"the fixture window of the trial log had {len(fr)} reports"
    return ""


_P4 = {}


def _s4prov():
    if "m" not in _P4:
        import importlib.util
        q = ROOT / "4_Targeted_Fuzzing/bin/provenance.py"
        spec = importlib.util.spec_from_file_location("_p4run", q)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _P4["m"] = m
    return _P4["m"]


def s4_stale(rd, cid, kern):
    res = rd / "4_fuzz/fuzz" / f"{cid}.{kern}.json"
    h = rd / "2_gen/harness" / f"{cid}.json"
    if not (res.is_file() and h.is_file()):
        return None
    try:
        d = json.loads(res.read_text())
        if d.get("run_state") == "run failed":
            return "the previous run did not shake it (run failed)"
        if d.get("run_state") == "not run":
            return None
        _st = d.get("_stamp") or {}
        was = (_st.get("harness_sha256") or "")
        now_ = "sha256:" + hashlib.sha256(h.read_bytes()).hexdigest()[:16]
        lab_was = str(_st.get("lab_version") or "")
    except Exception:
        return None
    try:
        lab_now = _s2prov().lab_version()
    except Exception:
        lab_now = ""
    if lab_was and lab_now and lab_was != lab_now:
        return (f"the lab changed after that verdict (lab_version {lab_was[:23]} -> "
                f"{lab_now[:23]})")
    _act = remeasure(rd).get(cid)
    if _act:
        return f"the diagnosis said to measure it again"
    if d.get("verdict") == "crashed" and not d.get("crash_confirm"):
        return "'the server died' was not confirmed by machine"
    try:
        fx_now = _s4prov().fixture_reset(kern)
    except Exception:
        fx_now = ""
    fx_was = str(_st.get("fixture_reset") or "")
    if fx_now and fx_now != fx_was:
        _why = fixture_polluted(rd, cid, kern)
        if _why:
            return (f"{_why} - the starting state changed after it "
                    f"(fixture_reset {fx_was[:20] or 'none'} -> {fx_now[:20]})")
    if not was:
        return None
    return None if was == now_ else "the harness changed after that verdict"


def s4_oracle_refusal(logfile):
    try:
        lines = logfile.read_text(errors="replace").splitlines()
    except OSError:
        return "the fuzz log did not contain a readable refusal reason"
    markers = ("a machine cannot judge the state observation specification",
               "a machine cannot judge the response assertion specification")
    for index in range(len(lines) - 1, -1, -1):
        if any(marker in lines[index] for marker in markers):
            for line in reversed(lines[max(0, index - 8):index]):
                detail = line.strip()
                if detail and not detail.startswith(("$ ", "!!")):
                    return detail[:600]
            return lines[index].strip()[:600]
    return "the fuzz log did not contain a refusal reason"


def s4_chain(rd, kern, pairs, failed, worker=0, tag=None):
    lf = rd / "4_fuzz" / f"s4.{tag or kern}.log"
    facility_failures = 0
    boot_fail_max = int(os.environ.get("S4_BOOT_FAIL_MAX", "3"))
    for i, (cid, reach) in enumerate(pairs):
        _halt = s4_halt(rd, kern)
        if _halt:
            log(rd, f"  !! stop mark before {cid}×{kern}: {_halt}")
            for c2, _r2 in pairs[i:]:
                s4_result(rd, c2, kern, "unjudged",
                          f"the whole lab facility was halted before this pair: {_halt}")
            return
        res = rd / "4_fuzz/fuzz" / f"{cid}.{kern}.json"
        if res.is_file():
            _st = s4_stale(rd, cid, kern)
            if not _st:
                try:
                    _pv = (json.loads(res.read_text()) or {}).get("verdict")
                except Exception:
                    _pv = "?"
                log(rd, f"  = {cid}×{kern} - it is already judged ({_pv}): the present harness · "
                        f"the same lab · the same image, and the diagnosis did not say to measure it "
                        f"again. It is not shaken again (the previous run's verdict stands)")
                continue
            _old = rd / "4_fuzz/fuzz/stale"
            _old.mkdir(parents=True, exist_ok=True)
            res.replace(_old / f"{cid}.{kern}.{now().replace(':', '')}.json")
            log(rd, f"  (retry) {cid}×{kern} - {_st}. Moving the old verdict to 4_fuzz/fuzz/stale "
                    f"and shaking it again")
        lim = s4_limits(rd, cid)
        if lim:
            s4_block(rd, cid, kern, lim)
            continue
        if reach == "partial":
            log(rd, f"  (o) {cid}×{kern} - shaking it on a partial reach. A report that fires is "
                    f"valid, but one that does not fire is **not a refutation**")
        rc = s4_one(rd, cid, kern, logfile=lf, worker=worker, reach=reach)
        if rc not in (0, 2, 5) and not res.is_file():
            log(rd, f"  (retry) {cid}×{kern} - rc={rc} and there is no result. Forced the {kern} lab "
                    f"down, bringing it up again and running it once more")
            lab(rd, "down", kern)
            lab_up(rd, [kern])
            rc = s4_one(rd, cid, kern, logfile=lf, worker=worker, reach=reach)
        if rc == 5:
            reason = s4_oracle_refusal(lf)
            why = ("S4 could not judge this candidate's oracle specification: "
                   + reason)
            s4_result(rd, cid, kern, "not_run", why, run_state="not run")
            log(rd, f"  (skip) {cid}×{kern} - {why}")
            continue
        if rc == 3:
            failed.append({"kernel": kern, "cand_id": cid,
                           "why": "the facility check failed (rc=3): export fixtures are missing. "
                                  f"Run `bash {PREP}/vm/run-lab.sh up {kern}` "
                                  "first"})
            why = f"{kern} export fixtures are missing (rc=3); this affects the whole lab"
            s4_halt(rd, kern, why)
            log(rd, f"  !! {kern}/{tag or kern}: the whole facility is not ready - the remaining "
                    f"{len(pairs) - i} pairs of this lane are not run. "
                    f"For the reason see {lf.name}")
            for c2, _r2 in pairs[i:]:
                s4_result(rd, c2, kern, "unjudged",
                          f"the facility was not ready, so this lane ({tag or kern}) was folded - "
                          f"it was not shaken (a run failure). See `4_fuzz/{lf.name}`")
            return
        if rc != 4 or res.is_file():
            facility_failures = 0
        if rc == 4 and not res.is_file():
            facility_failures += 1
            s4_result(rd, cid, kern, "unjudged",
                      f"the {kern} lab could not be reached after retry (rc=4); "
                      f"facility failure {facility_failures}/{boot_fail_max}")
            if facility_failures >= boot_fail_max:
                why = (f"the {kern} lab could not be reached for {facility_failures} "
                       "consecutive pairs")
                failed.append({"kernel": kern, "cand_id": cid, "why": why})
                s4_halt(rd, kern, why)
                for c2, _r2 in pairs[i + 1:]:
                    s4_result(rd, c2, kern, "unjudged",
                              f"the whole lab facility was halted: {why}")
                return
            lab(rd, "down", kern)
            lab_up(rd, [kern])
            continue
        if not res.is_file():
            log(rd, f"  !! {cid}×{kern} - fuzz.sh could not write a result (rc={rc}). "
                    f"Writing down only this pair as 'it could not run'; the lane continues")
            s4_result(rd, cid, kern, "unjudged",
                      f"fuzz.sh could not write a result (rc={rc}) - it is a run failure. "
                      f"Whether the shaking finished or not, **it is not a verdict**. "
                      f"See `4_fuzz/{lf.name}`")
            lab(rd, "down", kern)
            lab_up(rd, [kern])
            continue
        facility_failures = 0


def s4_result(rd, cid, kern, verdict, why, limits=(), run_state="run failed"):
    out = rd / "4_fuzz/fuzz"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{cid}.{kern}.json").write_text(json.dumps({
        "cand_id": cid, "kernel": kern, "at": now(),
        "verdict": verdict, "run_state": run_state, "verdict_why": why,
        "limits": list(limits),
        "executions": {"run": 0, "skipped_static_check": 0, "runner_failed": 0,
                       "drove_path": 0, "oracle_failed": 0, "hit_at": None},
        "report_counts": {"target": 0, "in_scope": 0, "out_of_scope": 0},
        "target_reports": [], "in_scope_reports": [], "out_of_scope_reports": [],
    }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def s4_block(rd, cid, kern, limits):
    s4_result(rd, cid, kern, "not_run",
              "the harness could not express this candidate's race, so S4 did not run",
              limits, run_state="not run")
    log(rd, f"  (pause) {cid}×{kern} - it is not shaken (not_run)")
    for l in limits:
        log(rd, f"      {l.get('kind')}: {str(l.get('why'))[:150]}")


def s4_halt(rd, kern=None, why=None):
    f = rd / "4_fuzz/HALT.json"
    if why is None:
        if not f.is_file():
            return None
        try:
            row = json.loads(f.read_text())
            if kern is None:
                return row
            if row.get("kernel") not in (None, kern):
                return None
            return row.get("why")
        except Exception:
            return ({"why": "there is a stop mark"} if kern is None
                    else "there is a stop mark")
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({
        "at": now(), "kernel": kern, "why": why,
        "_why": "this kernel's lab facility failed, not one candidate pair. Fix it, remove this file and resume.",
    }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return why


def run_s4(rd):
    _h = s4_halt(rd)
    if _h:
        _hk = _h.get("kernel") or "all kernels"
        log(rd, f"  !! the previous run left a stop mark for {_hk}: "
                f"{_h.get('why') or 'unknown reason'} - only that kernel is held. "
                "Other kernels continue; fix it and remove `4_fuzz/HALT.json` to resume it")
    _sc = rd / "4_fuzz/scope_caches.json"
    if not _sc.is_file():
        sh(rd, ["python3", ROOT / "bin/scope_caches.py", str(rd)], check=False)
        if not _sc.is_file():
            log(rd, "  !! could not make the list of in-scope dedicated caches "
                    "(4_fuzz/scope_caches.json) - a slab basis is counted as 'not measured'")
    ts, skipped, admitted = s4_targets(rd)
    _Q = {"s3_remeasure": "an S3 re-measurement(at the same hash as the S4 harness)",
          "diag": "the existing diagnosis strands", "s2": "S2(the harness and the oracle routing)",
          "labcheck": "a lab check(the kernel is off)"}
    _qn = {}
    for _s in skipped:
        _q = _s.get("queue") or "undecided"
        _qn[_q] = _qn.get(_q, 0) + 1
    (rd / "diag").mkdir(parents=True, exist_ok=True)
    (rd / "diag/next_queue.jsonl").write_text("".join(
        json.dumps({"cand_id": _s.get("cand_id"),
                    "kernels": _s.get("kernels") or [],
                    "queue": _s.get("queue") or "undecided",
                    "why": _s.get("why")}, ensure_ascii=False) + "\n"
        for _s in skipped), encoding="utf-8")
    log(rd, " the queues of the pairs left out: " + " · ".join(
        f"{_Q.get(k, k)} {v}" for k, v in sorted(_qn.items())))
    if _qn.get("undecided"):
        log(rd, f"  !! {_qn['undecided']} pairs with no queue - only a reason was written and they went "
                f"nowhere")
    npart = sum(1 for _c, _k, r in ts if r == "partial")
    log(rd, f"S4 - fuzzing ({len(ts)} candidate x kernel"
            + (f", of which {npart} on a partial reach" if npart else "")
            + (f" · {len(skipped)} left out because the harness could not run" if skipped else "") + ")")
    (rd / "4_fuzz").mkdir(parents=True, exist_ok=True)
    (rd / "4_fuzz/reach_quality.json").write_text(json.dumps({
        "_why": "the reach quality of the pairs S4 received. full = it drove the whole declared path / "
                "partial = it drove only part of it - that pair's 'no report' is **not a "
                "refutation**. skipped = the harness could not run at all and it was not put in "
                "",
        "pairs": {f"{c}.{k}": r for c, k, r in ts},
        "skipped": skipped,
        "discard_admitted": admitted,
    }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for s in skipped:
        log(rd, f"  (skip) {s['cand_id']} ({','.join(s['kernels'])}) - it was not put into S4: "
                f"{s['why']} [{s['gate']}]")
    _sigs = s4_reported_sigs(rd)
    if _sigs:
        _dup = [t for t in ts if s4_sig_seen(rd, t[0], t[1], _sigs)]
        if _dup:
            ts = [t for t in ts if t not in _dup] + _dup
            log(rd, f"  v moved the {len(_dup)} pairs whose signature already produced a target report "
                    f"to the very back (they are not left out) - "
                    f"{sorted({f for v in _sigs.values() for f in v})}")
    _only = only_set()
    if _only:
        _n0 = len(ts)
        ts = [t for t in ts if t[0] in _only]
        log(rd, f"  ONLY - narrowed S4 to {len(ts)} pairs (of {_n0} in all)")
    _ask = set(_only or ()) | set(remeasure(rd))
    _have = {c for c, _k, _r in ts}
    _why_of = {x["cand_id"]: x["why"] for x in skipped}
    _ni = {c: _why_of.get(c, "that pair is not in the S4 input list - one of the reach record, the harness or "
                             "the kernel routing is missing")
           for c in sorted(_ask - _have)}
    (rd / "4_fuzz/no_input.json").write_text(json.dumps({
        "_why": "**it cannot be run (there is no input)**. It was asked to be measured again but S4 has no "
                "input to take. The ledger counts this neither as 'not reproduced' nor as 'did not run' "
                "- the place to fix is different.",
        "asked": sorted(_ask), "ran": sorted(_ask & _have), "no_input": _ni,
    }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    if _ask:
        log(rd, f" - run again {len(_ask & _have)} · "
                f"cannot be run (no input) {len(_ni)}")
        for c, w in _ni.items():
            log(rd, f"  (x) {c} - it cannot be run (no input): {w}")
    by_kern = {}
    for cid, kern, reach in ts:
        by_kern.setdefault(kern, []).append((cid, reach))
    lanes = []
    for k, v in sorted(by_kern.items()):
        ws = lab_workers(k)
        for w in ws:
            chunk = v[w["i"]::len(ws)]
            if chunk:
                lanes.append((k, w["i"], w["tag"], chunk))
    if lanes:
        lab(rd, "down", "gcov", quiet=True)
    failed = []
    by_k = {}
    for _ln in lanes:
        by_k.setdefault(_ln[0], []).append(_ln)
    _free = host_mb() - HOST_RESERVE_MB
    _pend = sorted(by_k, key=lambda k: (lab_phase(k), k))
    _run = {}
    if _pend:
        log(rd, f"  the host {host_mb()}MB · reserved {HOST_RESERVE_MB}MB -> the budget "
                f"{_free}MB. The labs " + " · ".join(f"{k} {lab_mb(k)}MB" for k in _pend))

    def _labrun(k):
        try:
            lab_up(rd, [k])
            run_lanes(rd, by_k[k], failed)
        except Exception as e:
            log(rd, f"  !! the lane of the {k} lab stopped on an exception: {type(e).__name__}: {e}")

    while _pend or _run:
        _go = lab_fit(_free, _pend)
        if not _go and not _run:
            _go = [_pend[0]]
            log(rd, f"  !! the {_go[0]} lab ({lab_mb(_go[0])}MB) does not fit in the budget of {_free}MB "
                    f"- bringing it up anyway (if the host falls short, lower "
                    f"HOST_RESERVE_MB)")
        for _k in _go:
            _pend.remove(_k)
            _free -= lab_mb(_k)
            _t = threading.Thread(target=_labrun, args=(_k,), name=f"s4-lab-{_k}")
            _t.start()
            _run[_k] = _t
            log(rd, f"  > the {_k} lab ({lab_mb(_k)}MB) - the budget left is {_free}MB"
                    + (f", the labs waiting {_pend}" if _pend else ""))
        while True:
            _done = [k for k, t in _run.items() if not t.is_alive()]
            if _done:
                break
            time.sleep(10)
        for _k in _done:
            _run.pop(_k).join()
            lab(rd, "down", _k, quiet=True)
            _free += lab_mb(_k)
            log(rd, f"  (!) the {_k} lane is done - bringing the lab down. The budget left is {_free}MB"
                    + (f", the labs waiting {_pend}" if _pend else ""))
    if failed:
        (rd / "4_fuzz/blocked_setup.json").write_text(json.dumps({
            "_why": "the facility was not ready, so that kernel's lane was folded. This kernel's "
                    "'no report' is not a measurement - it has to be fixed and run again",
            "failed": failed,
        }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    else:
        (rd / "4_fuzz/blocked_setup.json").unlink(missing_ok=True)
    got = {p.stem for p in (rd / "4_fuzz/fuzz").glob("*.json")} \
        if (rd / "4_fuzz/fuzz").is_dir() else set()
    missing = [f"{c}.{k}" for c, k, _r in ts if f"{c}.{k}" not in got]
    if missing:
        log(rd, f"  !! {len(missing)} candidate x kernel with no result: {missing}")
        log(rd, "     fuzz.sh could not write a result - those pairs have no verdict. "
                "See the logs in 4_fuzz/")
        (rd / "4_fuzz/missing.json").write_text(
            json.dumps({"targets": [f"{c}.{k}" for c, k, _r in ts],
                        "missing": missing}, ensure_ascii=False, indent=1) + "\n",
            encoding="utf-8")
    else:
        (rd / "4_fuzz/missing.json").unlink(missing_ok=True)
    feedback(rd, "s4", rd / "4_fuzz/fuzz")
    if missing:
        log(rd, f"     s4 is not stamped done - running the same command again runs only "
                f"the {len(missing)} that are missing")
        return False
    mark(rd, "s4")
    return True



def run_diag(rd):
    rc = sh(rd, ["python3", ROOT / "bin/diagnose.py", "--round", rd],
            check=False)[0]
    if rc != 0:
        log(rd, "  warning: the diagnosis failed - going on with no strand distribution")
    mark(rd, "diag")
    return True


_ORC = {}


def _orc():
    if "m" not in _ORC:
        import importlib.util
        q = ROOT / "4_Targeted_Fuzzing/bin/oracle.py"
        spec = importlib.util.spec_from_file_location("_orc_run", q)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        _ORC["m"] = m
    return _ORC["m"]


def head_fn(r):
    import re as _re
    m = _re.search(r" in ([A-Za-z_][A-Za-z0-9_.]*)", str(r.get("head") or ""))
    if m:
        return m.group(1)
    for f in (r.get("frames") or []):
        if f not in ("dump_stack_lvl", "print_report", "kasan_report",
                     "srso_alias_return_thunk"):
            return f
    return ""


def origin_knfsd(r, scope, basefn=None):
    try:
        return _orc().origin_knfsd(r.get("text"), scope)
    except Exception:
        return []


def bg_sig(h):
    import re as _re
    h = _re.sub(r"0x[0-9a-f]+", "0xX", str(h or ""))
    return _re.sub(r"\b\d{3,}\b", "N", h)[:110]


def _mod1(name, path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run_rederive(rd):
    rc = sh(rd, ["python3", ROOT / "bin/rederive.py", "--round", rd],
            check=False)[0]
    if rc != 0:
        log(rd, "  warning: the path feedback did not get to the end - the next run carries it on")
    mark(rd, "rederive")
    return True


def s4_execution_count(row):
    stats = row.get("executions") or row.get("mutations") or {}
    return int(stats.get("run", stats.get("executions", 0)) or 0)


def write_result(rd):
    st = state(rd)
    n = st["round"]
    reach = [json.loads(p.read_text())
             for p in sorted((rd / "3_test/reach").glob("*.json"))] \
        if (rd / "3_test/reach").is_dir() else []
    fuzz = [json.loads(p.read_text())
            for p in sorted((rd / "4_fuzz/fuzz").glob("*.json"))
            if p.name.count(".") == 2] \
        if (rd / "4_fuzz/fuzz").is_dir() else []
    unver = jl(rd / "1_llm/pool/unverifiable.jsonl")

    import collections
    def execution_stats(row):
        return row.get("executions") or row.get("mutations") or {}
    def _inputs():
        rows = []
        for sub in ("3_test/reach", "3_test/run", "3_test/judge", "4_fuzz/fuzz",
                    "unverifiable"):
            d = rd / sub
            if not d.is_dir():
                continue
            fs = sorted(q for q in d.glob("*.json*") if q.is_file())
            if not fs:
                continue
            g = hashlib.sha256()
            newest = 0.0
            for q in fs:
                g.update(q.name.encode())
                g.update(q.read_bytes())
                newest = max(newest, q.stat().st_mtime)
            rows.append((sub, len(fs), "sha256:" + g.hexdigest()[:16],
                         time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(newest))))
        return rows

    L = [f"# round {n} - the results", "",
         f"started {st.get('started')}   ended {now()}",
         f"the selector `{st.get('select')}`"
         + ("  (a trial run - a round is the whole sweep)" if st.get("select") != "-" else ""), "",
         "what this summary read (the hashes and **the most recent modification time**):", "",
         "| input | files | hash | latest |", "|---|---|---|---|"]
    for _sub, _nf, _h, _t in _inputs():
        L.append(f"| `{_sub}` | {_nf} | `{_h}` | {_t} |")
    L += ["",
          "if a time is **later** than the \"ended\" above, it changed after the round was closed - "
          "`python3 run.py --check` says what changed.", ""]

    def _rs(f):
        if f.get("run_state"):
            return f["run_state"]
        return "ran" if f.get("verdict") == "exhausted" else "run failed"

    def _nr(f):
        return f.get("verdict") in ("not_reproduced", "exhausted", "blocked", "error")

    import importlib.util as _ilu
    _spec = _ilu.spec_from_file_location("_oracle4", S4 / "bin" / "oracle.py")
    _O4 = _ilu.module_from_spec(_spec)
    try:
        _spec.loader.exec_module(_O4)
        _bg_heads = _O4.frequent_heads(rd / "4_fuzz")
    except Exception as e:
        log(rd, f"  !! could not count the background head lines - {e}")
        _bg_heads = {}

        def _nh(h):
            return str(h or "").strip().lower()
        _O4.norm_head = _nh

    try:
        _same = _O4.frequent_heads(rd / "4_fuzz", min_cands=2,
                                   classes=_O4.DEFECT_CLASSES,
                                   include_targets=True)
    except Exception:
        _same = {}

    _scope4 = _O4.in_scope_fns()
    _rejudged = []
    for _f in fuzz:
        _hp = rd / "2_gen/harness" / f"{_f.get('cand_id')}.json"
        try:
            _h = json.loads(_hp.read_text()) if _hp.is_file() else {}
            _pref = _O4.kernel_prefixes(_f.get("kernel"))
            _f = _O4.rejudge_result(_f, _h, _bg_heads, _scope4, _pref)
        except Exception as _e:
            raise RuntimeError(f"could not rejudge {_f.get('cand_id')}×{_f.get('kernel')}: {_e}")
        _rejudged.append(_f)
    fuzz = _rejudged

    def _is_bg(r):
        return _O4.result_background_why(r, _bg_heads)

    def _tgt_reports(f):
        return _O4.result_target_reports(f, _bg_heads)

    def _ins_reports(f):
        return _O4.result_in_scope_reports(f, _bg_heads)

    def _bg_reports(f):
        return _O4.result_background_reports(f, _bg_heads)

    def _attribution(f):
        return _O4.result_attribution(f, _bg_heads)

    def _oracle_kinds(cid):
        for p, src in ((rd / "2_gen/harness" / f"{cid}.json", ""),
                       (rd / "1_llm/pool/inbox" / f"{cid}.json", " (the S1 record)")):
            if not p.is_file():
                continue
            try:
                os_ = json.loads(p.read_text()).get("oracle") or []
            except (OSError, ValueError):
                continue
            if os_:
                return [dict(o, _src=src) for o in os_]
        return []

    _tok = jl(rd / "tokens.jsonl")
    if _tok:
        _by = {}
        for _r in _tok:
            _k = _r.get("stage") or "?"
            _a = _by.setdefault(_k, {"calls": 0, "ok": 0, "tok": 0, "unknown": 0,
                                     "model": _r.get("model") or "",
                                     "effort": _r.get("effort") or ""})
            _a["calls"] += 1
            _a["ok"] += 1 if _r.get("ok") else 0
            _t = _r.get("total_tokens")
            if isinstance(_t, int):
                _a["tok"] += _t
            else:
                _a["unknown"] += 1
        L += ["## The token ledger", "",
              "`tokens.jsonl` - one row per LLM call. **A failed call is written too** "
              "(it spends tokens). codex gives only the total, so the input/output split is `null`.",
              "",
              "| stage | calls | answered | total tokens | total unknown | model | effort |",
              "|---|---:|---:|---:|---:|---|---|"]
        for _k in sorted(_by):
            _a = _by[_k]
            L += [f"| {_k} | {_a['calls']} | {_a['ok']} | {_a['tok']:,} | "
                  f"{_a['unknown']} | {_a['model']} | {_a['effort']} |"]
        _ts = sum(_a["tok"] for _a in _by.values())
        _cs = sum(_a["calls"] for _a in _by.values())
        L += [f"| **total** | **{_cs}** | | **{_ts:,}** | | | |", ""]

    _dgp = rd / "diag/summary.json"
    if _dgp.is_file():
        try:
            _dg = json.loads(_dgp.read_text())
        except Exception:
            _dg = None
        if _dg:
            _k4 = _dg.get("s4_not_reproduced") or {}
            _k3 = _dg.get("s3_given_up") or {}
            L += ["## The diagnosis of 'not reproduced' (the strands)", "",
                  "it is not a verdict - it is the strand of **why it did not reproduce**. "
                  "a = it cannot be written in the harness language · b = it was written but did not reach (value or order) · "
                  "c = it reached but the timing or concurrency fell short · d = the lab facility · "
                  "profile = outside the target profile (**not a failure**) · "
                  "unknown = it is in none of the four. The per-candidate record is `diag/<cid>.json`, "
                  "and for each premise it writes **what the machine saw (met)** apart from what it could not see.", "",
                  "| strand | S4 not reproduced | S3 gave up |", "|---|---:|---:|"]
            for _k in sorted(set(_k4) | set(_k3)):
                L += [f"| {_k} | {_k4.get(_k, 0)} | {_k3.get(_k, 0)} |"]
            L += [f"| **total** | **{sum(_k4.values())}** | **{sum(_k3.values())}** |",
                  "",
                  "the kinds of missing premise: "
                  + (" · ".join(f"{k} {v}" for k, v in
                                sorted((_dg.get("unmet_kinds") or {}).items(),
                                       key=lambda kv: -kv[1])) or "none"),
                  "",
                  f"the feedback queue holds {len(_dg.get('regenerate') or [])} - running S3 "
                  f"again regenerates them with that reason (`diag/regenerate.jsonl`). "
                  f"If the harness changes, the old S4 verdict is stale, so it is moved "
                  f"to `4_fuzz/fuzz/stale/` and shaken again.", ""]

    _n_ready = len(jl(rd / "1_llm/pool/export/for_s2.jsonl"))
    _n_s1 = _n_ready
    _si = rd / "2_gen/s2_input.json"
    if _si.is_file():
        try:
            _n_s1 = int(json.loads(_si.read_text())["n"])
        except Exception:
            pass
    _fuzz_cids = {f.get("cand_id") for f in fuzz}
    _parked_by_id = {r.get("cand_id"): r
                     for r in jl(rd / "2_gen/parked/parked.jsonl") if r.get("cand_id")}
    _parked = [r for cid, r in sorted(_parked_by_id.items()) if cid not in _fuzz_cids]
    _n_park = len(_parked)
    _n_hlang = sum(1 for r in _parked if r.get("why") == "harness_language_missing")
    _harness_cids = {p.stem for p in (rd / "2_gen/harness").glob("*.json")}
    _ready_cids = {r.get("cand_id") for r in jl(rd / "1_llm/pool/export/for_s2.jsonl")}
    _merge_manifest = {}
    _merge_path = rd / "1_llm/merge/manifest.json"
    if _merge_path.is_file():
        _merge_manifest = json.loads(_merge_path.read_text())
    _merge_by_rep = {g.get("representative"): g for g in _merge_manifest.get("groups") or []}
    _merge_pre = int(_merge_manifest.get("pre_count") or len(_ready_cids))
    _merge_post = int(_merge_manifest.get("post_count") or len(_ready_cids))
    _off_cids = {p.stem for p in (rd / "off_profile").glob("*.json")}
    _skip_by_id = {r.get("cand_id"): r
                   for r in jl(rd / "2_gen/out/gen_prompts/skipped.jsonl") if r.get("cand_id")}
    _dropped = [r for cid, r in sorted(_skip_by_id.items())
                if cid not in (_fuzz_cids | _harness_cids | set(_parked_by_id)
                               | _ready_cids | _off_cids)]
    _n_skip = len(_dropped)
    _n_off = len(list((rd / "off_profile").glob("*.json")))         if (rd / "off_profile").is_dir() else 0
    _n_prompt = len(list((rd / "2_gen/out/gen_prompts").glob("*.md"))) \
        if (rd / "2_gen/out/gen_prompts").is_dir() else 0
    _n_harn = len(list((rd / "2_gen/harness").glob("*.json"))) \
        if (rd / "2_gen/harness").is_dir() else 0
    _build_rejects = [json.loads(p.read_text())
                      for p in (rd / "2_gen/out/build").glob("*.json")]
    _build_by = collections.Counter(r.get("category") or "static_rejection"
                                    for r in _build_rejects)
    _card_review = {}
    _card_review_path = rd / "1_llm/card_review/summary.json"
    if _card_review_path.is_file():
        _card_review = json.loads(_card_review_path.read_text())
    _n_reach = len(reach)
    _n_pass = sum(1 for r in reach if r.get("gate") == "pass")
    _n_order_unconfirmed = sum(1 for r in reach if r.get("gate") == "order_unconfirmed")
    _n_strong = sum(1 for r in reach if r.get("strong_signal"))
    _s3_terminal = jl(rd / "3_test/gate/given_up.jsonl")
    _n_s3_hlang = sum(1 for r in _s3_terminal
                      if r.get("kind") == "harness_language_missing")
    _n_discard = sum(1 for r in _s3_terminal if r.get("kind") in ("discard", "DISCARD"))
    _n_cap = sum(1 for r in _s3_terminal if r.get("kind") == "cap_reached")
    _cap_to_s4 = sum(1 for r in _s3_terminal
                     if r.get("kind") == "cap_reached" and
                     any(x.get("cand_id") == r.get("cand_id") and
                         (x.get("gate") in ("pass", "order_unconfirmed") or
                          x.get("strong_signal")) for x in reach))
    _background_paths = [(r.get("cand_id"), row)
                         for r in reach for row in r.get("background_paths") or []]
    _n_judge_invalid = sum(
        1 for path in (rd / "3_test/gate").glob("*.jsonl")
        for row in jl(path) if row.get("gate") == "judge_invalid")
    _n_s4 = len(fuzz)
    _not_run = [f for f in fuzz if f.get("verdict") == "not_run"]
    _s2_not_run = [r for r in jl(rd / "2_gen/parked/not_run.jsonl")
                   if r.get("kind") == "concurrency_inexpressible"]
    _ran_pairs = [f for f in fuzz if s4_execution_count(f)]
    _n_rep = sum(1 for f in fuzz if _attribution(f) == "target")
    _n_bgp = sum(1 for f in fuzz if _bg_reports(f))
    _n_exec = sum(s4_execution_count(f) for f in fuzz)
    _n_drove = sum(execution_stats(f).get("drove_path", 0) for f in fuzz)
    unjudged = [f for f in fuzz if f.get("verdict") == "unjudged"]
    nofire = [f for f in fuzz if f.get("run_state") == "oracle did not fire"]
    _known_verdicts = {"reported", "not_reproduced", "exhausted", "blocked", "error",
                       "unjudged", "crashed", "not_run"}
    _unknown_verdicts = sorted({str(f.get("verdict")) for f in fuzz
                                if f.get("verdict") not in _known_verdicts})
    assert not _unknown_verdicts, f"unknown S4 verdicts: {_unknown_verdicts}"
    assert len(fuzz) == sum(1 for f in fuzz if f.get("verdict") in _known_verdicts)
    _verdict_partition = collections.Counter(f.get("verdict") for f in fuzz)
    assert sum(_verdict_partition.values()) == _n_s4, \
        "the S4 verdict partition does not match the result-file count"
    assert not ({r.get("cand_id") for r in _parked} & _fuzz_cids), \
        "held-back candidates also have S4 results"
    _oos = [c for c in jl(rd / "1_llm/pool/candidates.jsonl")
            if str(c.get("state") or "").startswith("out of scope(S0 narrowing)")]
    if _oos:
        _byd = {}
        for _c in _oos:
            _f = (_c.get("location") or {}).get("file") or ""
            _k = "/".join(_f.split("/")[:2])
            _byd[_k] = _byd.get(_k, 0) + 1
        L += [f"**out of scope(S0 narrowing) {len(_oos)}** - candidates that fell out when the S0 scope was "
              f"redrawn to four directories. It is not a quality drop, and their S2, S3 and S4 "
              f"output was not removed either: "
              + " · ".join(f"{k} {v}" for k, v in sorted(_byd.items(), key=lambda kv: -kv[1]))
              + ".", ""]
    L += ["## The funnel - how far the candidates got", "",
          "| stage | count |",
          "|---|---|",
          f"| candidates S1 sent down in this run (the S2 input) | {_n_s1} |",
           f"| S1 candidates before whole-pool merge | {_merge_pre} |",
           f"| S1 representatives after whole-pool merge | {_merge_post} |",
          f"| S1 card corrections | {sum((_card_review.get('corrections') or {}).values())} |",
          f"| S1 card prose warnings | {sum((_card_review.get('warnings') or {}).values())} |",
          f"| S1 card repair calls / succeeded / failed | "
          f"{(_card_review.get('repairs') or {}).get('attempted', 0)} / "
          f"{(_card_review.get('repairs') or {}).get('succeeded', 0)} / "
          f"{(_card_review.get('repairs') or {}).get('failed', 0)} |",
          *[f"| S1 card rejected after repair: {kind} | {n} |"
            for kind, n in sorted((_card_review.get('final_rejections') or {}).items())],
          f"| ready left for the next run (for_s2 now) | {_n_ready} |",
          f"| held back by S2 (a kernel this round does not run) | {_n_park} |",
          f"| held back: harness language missing (pipeline gap, not a hypothesis failure) | {_n_hlang} |",
          f"| outside the target profile (RDMA · an IP or link layer outside the default profile - not a failure) "
          f"| {_n_off} |",
          f"| dropped by S2 (the harness language cannot write it) | {_n_skip} |",
          *[f"| S2 refused: {kind} | {n} |" for kind, n in sorted(_build_by.items())],
          f"| S2 not run (NLM-only concurrency, after assembly and before S3) | {len(_s2_not_run)} |",
          f"| S2 prompts | {_n_prompt} |",
          f"| **S2 harnesses** | **{_n_harn}** |",
          f"| S3 reach measurements | {_n_reach} |",
          f"| S3 whole path reached (gate=pass) | {_n_pass} |",
          f"| S3 trigger line reached, order unconfirmed (sent to S4) | {_n_order_unconfirmed} |",
          f"| S3 harness language missing (pipeline gap, not a hypothesis failure) | {_n_s3_hlang} |",
          f"| S3 discarded by cited judge evidence | {_n_discard} |",
          f"| S3 attempt cap reached (of which sent to S4 through best L4) | "
          f"{_n_cap} ({_cap_to_s4} to S4) |",
          f"| S3 judge outputs rejected by machine validation | {_n_judge_invalid} |",
          f"| S3 strong signals sent to S4 regardless of reach | {_n_strong} |",
          f"| **S4 candidate x kernel result files** | **{_n_s4}** |",
          f"| **candidate x kernel S4 really tested** | **{len(_ran_pairs)}** |",
          f"| S4 not run (`concurrency_inexpressible`) | {len(_not_run)} |",
          f"| the S4 verdict - not reproduced (ran / run failed) | "
          f"{sum(1 for f in fuzz if _nr(f) and _rs(f) == 'ran')} / "
          f"{sum(1 for f in fuzz if _nr(f) and _rs(f) == 'run failed')} |",
          f"| the S4 verdict - **the oracle did not fire** (it could not be measured ) "
          f"| {len(nofire)} |",
          f"| S4 runs · of which drove the path | {_n_exec} · {_n_drove} |",
          f"| **target reports** | **{_n_rep}** |",
           f"| pairs with an indeterminate verdict | {len(unjudged)} |",
          f"| pairs with a report told apart as background noise (taken out of target) | {_n_bgp} |",
          ""]
    if _n_s4 and not _n_exec:
        L += ["**there are 0 runs.** The report counts above mean nothing - "
              "the harness could not run.", ""]
    if _n_drove == 0 and _n_exec:
        L += ["**it never drove the path once.** The absence of a report is "
              "not a refutation.", ""]

    if _background_paths:
        L += ["## Background-start paths (supporting evidence only)", "",
              "These paths begin at a source-registered workqueue/timer callback. "
              "They are recorded but are not required for L3 when another remote path exists.", "",
              "| candidate | path | observed | registration evidence |",
              "|---|---|---:|---|"]
        for _cid, _row in _background_paths:
            _ev = _row.get("evidence") or {}
            L.append(f"| `{_cid}` | `{_row.get('path')}` | "
                     f"{'yes' if _row.get('observed') else 'no'} | "
                     f"`{_ev.get('file')}:{_ev.get('line')}` |")
        L += [""]

    rep = [f for f in fuzz if _attribution(f) == "target"]
    bg_only = [f for f in fuzz if _attribution(f) == "background"]
    crashed = [f for f in fuzz if f.get("verdict") == "crashed"]

    notrep = [f for f in fuzz if _nr(f)]
    errored = [f for f in notrep if _rs(f) == "run failed"]
    assert len(rep) == _n_rep, "the displayed target-report list does not match its total"
    s4_missing = {}
    _mp = rd / "4_fuzz/missing.json"
    if _mp.is_file():
        try:
            s4_missing = json.loads(_mp.read_text())
        except Exception:
            s4_missing = {}
    _rq = {"pairs": {}, "skipped": []}
    _rp = rd / "4_fuzz/reach_quality.json"
    if _rp.is_file():
        try:
            _rq = json.loads(_rp.read_text())
        except Exception:
            pass
    _reach = _rq.get("pairs") or {}

    def _pair(f):
        return f"{f.get('cand_id')}.{f.get('kernel')}"

    _admitted = set(_rq.get("discard_admitted") or [])
    partial = [f for f in fuzz if _reach.get(_pair(f)) == "partial"]
    part_quiet = [f for f in partial
                  if f.get("verdict") in ("not_reproduced", "exhausted")]

    if crashed:
        L += ["## Final - the server died", "",
              f"in {len(crashed)} cases **the server stopped answering.** Even with no "
              "KASAN report this is a result in itself - a service was stopped "
              "from remote. This is what a person should look at first.", ""]
        for f in crashed:
            m = execution_stats(f)
            L += [f"### {f['cand_id']} × {f['kernel']}  (crashed)", "",
                  f"it died at execution {m.get('hit_at')} of {m.get('repeats', m.get('run', 0))}. "
                  f"The reason: {str(f.get('verdict_why') or '')[:300]}",
                  "",
                  "**the reproduction material**: "
                  f"`4_fuzz/fuzz/{f['cand_id']}.{f['kernel']}.json`, "
                  f"the console and dmesg are in `4_fuzz/dmesg/`.", ""]

    _unresp = [r for r in reach if r.get("server_unresponsive")]
    if _unresp:
        L += ["## The server stopped answering (during the S3 measurement)", "",
              f"{len(_unresp)} cases. A correct call was sent and there was no answer - setup "
              "was already done (a handle was obtained and rpcbind gave a port). **It is not a "
              "defect of the harness but a result.** It was not regenerated.", ""]
        for r in _unresp:
            L += [f"### {r.get('cand_id')}", "",
                  f"{str(r.get('gate_why') or '')[:400]}", "",
                  f"the transcript is `3_test/run/{r.get('cand_id')}.json`. "
                  "If S4 took this candidate, it confirms it with a reboot and dmesg - "
                  "see the S4 section below.", ""]

    if _parked:
        _byk = collections.defaultdict(list)
        for _s in _parked:
            _byk[",".join(_s.get("kernels_needed") or [str(_s.get("why") or "no runnable kernel")])].append(
                _s.get("cand_id"))
        L += ["## Held back - candidates this round did not run", "",
              f"{len(_parked)} of them after removing candidates that have an S4 result. "
              "**No S4 result exists for these candidates** - it is not that there is no report but that it was not run, "
              "and **it is not a refutation.**", ""]
        for _k in sorted(_byk):
            L += [f"- `{_k}` {len(_byk[_k])}: "
                  + ", ".join(f"`{c}`" for c in sorted(_byk[_k]))]
        L += ["",
              "the reason is written per candidate in `2_gen/parked/parked.jsonl`. "
              "A round that turns that kernel on has to pick them up.", ""]
    L += ["## Final - the kernel reports", ""]
    if not rep:
        _why_empty = []
        if crashed:
            _why_empty.append(f"the {len(crashed)} server deaths are above")
        if errored:
            _why_empty.append(f"{len(errored)} oracle failures")
        if s4_missing.get("missing"):
            _why_empty.append(
                f"{len(s4_missing['missing'])} pairs with no result at all")
        if _parked:
            _why_empty.append(f"the {len(_parked)} candidates that were not run are above")
        L += ["No report."
              + (f"  (but {' · '.join(_why_empty)})"
                 if _why_empty else ""), "",
              "**It does not mean there is no vulnerability** - it means it did not reproduce with "
              "this round's exact S2 seed executions.", ""]
    for f in rep:
        _mg = _merge_by_rep.get(f["cand_id"]) or {}
        L += [f"### {f['cand_id']} × {f['kernel']}"
              + ("  (a partial reach)" if _reach.get(_pair(f)) == "partial" else ""), "",
              f"it fired at execution {execution_stats(f).get('hit_at')} of {execution_stats(f).get('run')}."
              + ("  **It did not drive the whole declared path, but the report fired** - "
                 "a report that fired is valid in itself."
                 if _reach.get(_pair(f)) == "partial" else ""),
              "",
              "```"]
        if _mg.get("merged_from"):
            L += ["Inherited by merged members: "
                  + ", ".join(f"`{x}`" for x in _mg["merged_from"]),
                  f"Merge reason: {_mg.get('reason')}", ""]
        for r in _tgt_reports(f):
            L += [r["head"], f"  the target function it hit: {r.get('target_hit')}"]
        for r in (f.get("assert_reports") or []):
            t = (r.get("trigger") or {})
            for o in (t.get("oracles") or []):
                if o.get("verdict") != "violated":
                    continue
                L += [f"the response assertion broke - steps[{o.get('step')}] "
                      f"{o.get('predicate')}"]
        if not _tgt_reports(f):
            L += ["(there is no kernel report - the verdict was made by the response assertion)"]
        L += ["```", ""]
        _ok = _oracle_kinds(f["cand_id"])
        L += ["the oracle: "
              + (" · ".join(f"`{o.get('kind')}` {o.get('match')}"
                              f"{o.get('_src') or ''}" for o in _ok)
                 or "there is no declaration")
              + "  -> the report that fired "
              + " · ".join(sorted({f"`{r.get('report_class')}`"
                                   for r in _tgt_reports(f)})), ""]
        L += ["",
              "**Whether it is a vulnerability is for a person to say.** The reproduction material is "
              f"the `repro` of `4_fuzz/fuzz/{f['cand_id']}.{f['kernel']}.json`.", ""]

    if part_quiet or (_rq.get("skipped") or []) or _admitted:
        L += ["## Shaken but **not a refutation**", ""]
        if _admitted:
            L += [f"{len(_admitted)} pairs are **candidates S3 DISCARDed** - the feedback budget "
                  "was used up but they drove part of the path, so they were shaken. A report that "
                  "fires is valid, and one that does not fire is **not a refutation**. The DISCARD "
                  "numbers of S3 are unchanged.", ""]
        if part_quiet:
            L += [f"{len(part_quiet)} pairs were shaken **without driving the whole declared path** "
                  "and no report fired. The verdict is `not reproduced` but it is "
                  "**not a refutation** - what happens with the whole path driven is unknown.", ""]
            for f in part_quiet:
                m = execution_stats(f)
                L.append(f"- `{f['cand_id']}×{f['kernel']}` {m.get('repeats', m.get('run', 0))} executions "
                         f"(of which {m.get('drove_path') or 0} drove the path)")
            L.append("")
        for s in (_rq.get("skipped") or []):
            L.append(f"- `{s.get('cand_id')}` ({','.join(s.get('kernels') or [])}) "
                     f"- **it was not put into S4**: {s.get('why')} "
                     f"[{s.get('gate')}] {str(s.get('gate_why') or '')[:120]}")
        L.append("")

    _ar = [(f, r) for f in fuzz for r in (f.get("assert_reports") or [])]
    _ac = [(f, r) for f in fuzz for r in (f.get("assert_contradicted") or [])]
    _au = [(f, r) for f in fuzz for r in (f.get("assert_judged") or [])
           if r.get("verdict") == "unjudged"]
    _ai = [(f, r) for f in fuzz for r in (f.get("assert_judged") or [])
           if r.get("verdict") == "inverted_suspected"]
    if _ar or _ac or _au or _ai:
        L += ["## The machine oracle reports (`assert` · `probe` · `leak`)", ""]
        L += ["the verdict was **made by a machine** - it computes an expression (assert, probe) or "
              "compares kmemleak's two scans with the target function (leak). A report is "
              "only one that **violated under the trigger and satisfied under the control** - "
              "which is why the control is part of the verdict. "
              "**Whether it is a vulnerability is for a person to say.**", ""]
        if not _ar:
            L += ["No report.", ""]
        for f, r in _ar:
            t, c = (r.get("trigger") or {}), (r.get("control") or {})
            _kd = r.get("oracle_kind") or "assert"
            L += [f"### {f['cand_id']} × {f['kernel']}  (execution {r.get('n')}, "
                  f"the oracle `{_kd}`)", ""]
            if _kd == "leak":
                L += [f"- kmemleak: {t.get('why')}  {t.get('counts')}"]
                for x in (t.get("reports") or [])[:6]:
                    L += [f"  - size {x.get('size')} · the target function "
                          f"{x.get('target_hit')}",
                          f"    - the backtrace: {' -> '.join((x.get('frames') or [])[:6])}"]
            else:
                for o in (t.get("oracles") or []):
                    if o.get("verdict") != "violated":
                        continue
                    if _kd == "probe":
                        L += [f"- the observation `{o.get('attach')}` · the step "
                              f"`steps[{o.get('when')}]`",
                              f"  - the expression `{o.get('predicate')}` - left "
                              f"`{o.get('lhs')}` · right `{o.get('rhs')}`",
                              f"  - the observation: "
                              f"{json.dumps(o.get('observed'), ensure_ascii=False)[:300]}",
                              f"  - the basis: {o.get('spec')}",
                              f"  - the control: {(o.get('control') or {}).get('why')} -> "
                              f"**{c.get('verdict')}**"]
                        continue
                    v = (o.get("violations") or [{}])[0]
                    L += [f"- the step `steps[{o.get('step')}]` · the field `{o.get('field')}`",
                          f"  - the expression `{o.get('predicate')}` - false in "
                          f"**{o.get('n_violated')} of {o.get('n_obs')} observations**",
                          f"  - the observed values left `{v.get('lhs')}` · right `{v.get('rhs')}` "
                          f"(the response status `{v.get('status')}`)",
                          f"  - the basis: {o.get('spec')}",
                          f"  - the control: {(o.get('control') or {}).get('why')} -> "
                          f"**{c.get('verdict')}**"]
                    if o.get("notes"):
                        L.append(f"  - note: {' · '.join(o['notes'][:3])}")
            L += ["",
                  f"the reproduction material is `4_fuzz/mut/{f['cand_id']}.{f['kernel']}/{r.get('n')}/` "
                  f"(the harness, the seed, the control seed, the transcript and the observations).", ""]
        if _ai:
            L += ["### What looks like an inverted expression (not counted as a report)", ""]
            for f, r in _ai:
                L.append(f"- `{f['cand_id']}×{f['kernel']}` execution {r.get('n')}: "
                         f"the trigger satisfied it and **the control violated it** - it looks like the "
                         f"expression holds the defect condition rather than the expectation. The expression has to be fixed and "
                         f"told again")
            L.append("")
        if _ac:
            L += ["### What the control refuted (not counted as a report)", ""]
            for f, r in _ac:
                o = ((r.get("trigger") or {}).get("oracles") or [{}])[0]
                L.append(f"- `{f['cand_id']}×{f['kernel']}` execution {r.get('n')}: "
                         f"`{o.get('predicate')}` - both the trigger and the control violated it. "
                         f"**This input is not the cause**")
            L.append("")
        if _au:
            L += ["### What could not be told", ""]
            for f, r in _au[:20]:
                o = ((r.get("trigger") or {}).get("oracles") or [{}])[0]
                L.append(f"- `{f['cand_id']}×{f['kernel']}` execution {r.get('n')}: "
                         f"{str(o.get('why') or r.get('why'))[:160]}")
            L.append("")

    _grp = {}
    for f in fuzz:
        for r, is_tgt in ([(x, True) for x in (f.get("target_reports") or [])]
                          + [(x, False) for x in (f.get("in_scope_reports") or [])]):
            if _is_bg(r):
                continue
            nh = _O4.report_signature(r)
            cids = _same.get(nh)
            if not cids:
                continue
            g = _grp.setdefault(nh, {"head": r["head"][:140], "cids": set(cids),
                                     "tgt": set(), "n": 0})
            g["n"] += 1
            if is_tgt:
                g["tgt"].add(f"{f['cand_id']}×{f['kernel']}")
    if _grp:
        L += ["## The same defect fired under several candidates", "",
              f"{len(_grp)} head lines fired under several different candidates. "
              "**It is not noise** - the kernel printed the same memory error, and the frequency "
              "means several paths reach the same defect. In a pair where the target function matches, "
              "it was still **counted as a target report**.", ""]
        for g in sorted(_grp.values(), key=lambda x: -len(x["cids"])):
            L.append(f"- `{g['head']}` - {len(g['cids'])} candidates "
                     f"({', '.join(sorted(g['cids'])[:8])}"
                     + (" …" if len(g["cids"]) > 8 else "") + ")"
                     + (f". The pairs counted as target: "
                        + ", ".join(f"`{x}`" for x in sorted(g["tgt"]))
                        if g["tgt"] else ". No pair was counted as target"))
        L.append("")

    _bgall = [(f, r, why) for f in fuzz for r, why in _bg_reports(f)]
    L += ["## Reports told apart as background noise", ""]
    if not _bgall:
        L.append("None.")
    else:
        L += [f"{len(_bgall)} of them. **They were not woken by our input** - either they were already "
              "in the baseline before the run, or they are head lines common to several candidates at a place "
              "that is not the target. They were taken out of the target reports, and the full text is "
              "still in `4_fuzz/fuzz/dmesg/`.", ""]
        _byh = {}
        for f, r, why in _bgall:
            _byh.setdefault(r["head"][:120], [why, 0, set()])
            _byh[r["head"][:120]][1] += 1
            _byh[r["head"][:120]][2].add(f["cand_id"])
        for h, (why, n, cids) in sorted(_byh.items(), key=lambda kv: -kv[1][1]):
            L.append(f"- `{h}` - {n} / {len(cids)} candidates "
                     f"({', '.join(sorted(cids)[:8])}"
                     + (" …" if len(cids) > 8 else "") + f"). {why}")
        if bg_only:
            L += ["", f"of those, **{len(bg_only)} pairs S4 wrote as `reported` have "
                  "no target report left** - the verdict stood on background noise: "
                  + ", ".join(f"`{f['cand_id']}×{f['kernel']}`" for f in bg_only)]
    L.append("")

    if unjudged:
        L += ["## Pairs whose oracle was indeterminate", "",
              f"{len(unjudged)} pairs. The stored observations cannot support either a report or "
              "'not reproduced' (for example, a probe field was constant, a control missed the path, "
              "or the control missed the path).", ""]
        for f in unjudged:
            detail = str(f.get("verdict_why") or "the oracle could not be judged")[:240]
            L.append(f"- `{f['cand_id']}×{f['kernel']}` — {detail}")
        L.append("")

    try:
        _scope = _orc().in_scope_fns()
        _basefn = _orc().base_fn
    except Exception:
        _scope, _basefn = {}, (lambda x: x)
    _insbg, _outbg, _byorigin = {}, 0, 0
    for f, r, why in _bgall:
        _fn = _basefn(head_fn(r))
        _og = [] if _fn in _scope else origin_knfsd(r, _scope, _basefn)
        if _fn in _scope or _og:
            k = bg_sig(r.get("head"))
            e = _insbg.setdefault(k, {"n": 0, "pairs": set(), "first": None,
                                      "fn": _fn, "cls": r.get("report_class"),
                                      "frames": (r.get("frames") or [])[:5],
                                      "file": _scope.get(_fn), "why": why,
                                      "origin_fns": set()})
            e["n"] += 1
            if _og:
                e["origin_fns"].update(_og)
                _byorigin += 1
            e["pairs"].add(f"{f['cand_id']}×{f['kernel']}")
            _at = f.get("at")
            if e["first"] is None or (_at and _at < e["first"]):
                e["first"] = _at
        else:
            _outbg += 1
    L += ["## In-scope background (it is not thrown away)", ""]
    if not _insbg:
        L.append("None.")
    else:
        L += [f"the {len(_bgall)} background reports were told apart by their **head function**: in scope "
              f"{sum(e['n'] for e in _insbg.values())} (signatures {len(_insbg)}) · "
              f"out of scope {_outbg}.", "",
              "it is told by the **head function**, not by `scope_hit` - KMSAN prints the origin stack "
              "too, so a net function gets mixed into the stack of an mm defect. In-scope background is "
              "**what remotely reachable code produced while we were shaking it** and is a place S1 did not "
              "give as a candidate - one bundle per signature is given as the next round's "
              "input (`recheck_bundles.jsonl`).", "",
              f"of those, the ones counted as in scope because **the head is out of scope but the origin stack (stored to memory at · "
              f"created at) has a KNFSD frame**: "
              f"{_byorigin}. Looking only at the head function loses all of KMSAN's "
              f"'a value made in scope and used out of scope'.", ""]
        for k, e in sorted(_insbg.items(), key=lambda kv: -kv[1]["n"]):
            L.append(f"- `{k}` - {e['n']} / {len(e['pairs'])} pairs · first "
                     f"{str(e['first'])[:19]} · `{e['fn']}`"
                     + (f" ({e['file']})" if e.get("file") else "")
                     + f" · {e['cls']}")
        _rb = rd / "recheck_bundles.jsonl"
        _rows = []
        for k, e in sorted(_insbg.items(), key=lambda kv: -kv[1]["n"]):
            _lens = "concurrency" if e["cls"] in ("kcsan",) else (
                "memory" if e["cls"] in ("kasan", "kmsan", "kfence") else "lifetime")
            _rows.append({
                "signature": k, "head_fn": e["fn"], "file": e.get("file"),
                "report_class": e["cls"], "count": e["n"],
                "pairs": sorted(e["pairs"])[:12], "pair_count": len(e["pairs"]),
                "first_seen": e["first"], "frames": e["frames"],
                "lens": _lens,
                "origin_knfsd": sorted(e.get("origin_fns") or []),
                "basis": ("the S0 scope (the head function) - the fn of surface.jsonl"
                          if not e.get("origin_fns") else
                          "the S0 scope (a KNFSD frame of the **origin stack**) - the head is out of "
                          "scope but the value was made in scope (KMSAN)"),
                "_why": "**it is in-scope background.** It was buried as background but its head function is inside "
                        "the S0 scope - it is a defect in remotely reachable code we woke and "
                        "S1 did not give as a candidate. The next round takes this one signature "
                        "as a bundle and judges it through that lens. **If the S0 scope is redrawn, "
                        "this list has to be filtered again** (the basis is that scope).",
            })
        _kept = recheck_merge(_rb, "s4_background", _rows)
        L += ["", f"-> gave {len(_rows)} bundles into `recheck_bundles.jsonl` "
              f"(the {_kept} rows of other producers were left as they were) "
              "(one per signature · the basis is the head function in the S0 scope · the lens was "
              "set by the report kind). **If the S0 scope is redrawn, it has to be filtered again.**"]
    L.append("")

    _labrep = {}
    for f in fuzz:
        for r in (f.get("lab_in_scope_reports") or []):
            k = bg_sig(r.get("head"))
            e = _labrep.setdefault(k, {"n": 0, "pairs": set(), "first": f.get("at"),
                                       "cls": r.get("report_class"),
                                       "frames": (r.get("frames") or [])[:5],
                                       "fn": head_fn(r)})
            e["n"] += 1
            e["pairs"].add(f"{f['cand_id']}×{f['kernel']}")
    L += ["## In-scope reports the lab produced (the fixture window)", ""]
    if not _labrep:
        L.append("None.")
    else:
        L += [f"{len(_labrep)} signatures · {sum(e['n'] for e in _labrep.values())} reports. "
              "They fired **before** the harness sent its first request, so they are not that pair's target. "
              "But they are **defect reports inside the S0 scope** - on a clean image the "
              "fixtures (the export, the files, the mount) woke an in-scope defect, and that too "
              "is a find. It is not buried as background and is given as a bundle.", ""]
        for k, e in sorted(_labrep.items(), key=lambda kv: -kv[1]["n"]):
            L.append(f"- `{k}` - {e['n']} / {len(e['pairs'])} pairs · "
                     f"`{e['fn']}` · {e['cls']}")
        _rb2 = rd / "recheck_bundles.jsonl"
        _lrows = []
        for k, e in sorted(_labrep.items(), key=lambda kv: -kv[1]["n"]):
            _lens2 = "concurrency" if e["cls"] in ("kcsan",) else (
                "memory" if e["cls"] in ("kasan", "kmsan", "kfence") else "lifetime")
            _lrows.append({
                "signature": k, "head_fn": e["fn"],
                "file": (_scope or {}).get(_basefn(e["fn"])),
                "report_class": e["cls"], "count": e["n"],
                "pairs": sorted(e["pairs"])[:12], "pair_count": len(e["pairs"]),
                "first_seen": e["first"], "frames": e["frames"], "lens": _lens2,
                "basis": "**an in-scope report the lab produced** - it fired in the fixture window (before the harness's "
                         "requests) and is a defect strand inside the S0 scope",
                "_why": "it is not that pair's target report (the window is the fixture one). Still, "
                        "on a clean image the fixtures woke **an in-scope defect**, so it is "
                        "not thrown away - the next round takes this signature as a bundle and "
                        "judges it through that lens.",
            })
        recheck_merge(_rb2, "s4_lab_fixture", _lrows)
        L += ["", f"-> **appended** {len(_lrows)} bundles to `recheck_bundles.jsonl` "
              "(the basis is written as 'an in-scope report the lab produced' to tell it from in-scope background)."]
    L.append("")

    ins = [(f, r) for f in fuzz for r in _ins_reports(f)]
    _ins_by_sig = {}
    for _f, _r in ins:
        _sig = _O4.report_signature(_r)
        _e = _ins_by_sig.setdefault(_sig, {"report": _r, "pairs": []})
        _e["pairs"].append(f"{_f['cand_id']}×{_f['kernel']}")
    L += ["## Final - in-scope findings (not the candidate target)", ""]
    if not _ins_by_sig:
        L.append("None.")
    else:
        L += [f"{len(_ins_by_sig)} head signatures across {len(ins)} pair reports. "
              "The defect head is in S0 scope, but it does not match that candidate's target. "
              "Signatures are deduplicated here; every pair remains in the rejudged JSON.", ""]
        for _e in _ins_by_sig.values():
            _r = _e["report"]
            L.append(f"- `{_r['head']}` — pairs "
                     + ", ".join(f"`{p}`" for p in sorted(set(_e["pairs"])))
                     + f"; head functions {_r.get('head_fns') or []}")
    L.append("")

    callers = [(f, r) for f in fuzz for r in (f.get("caller_in_scope_reports") or [])]
    L += ["## Reports with an in-scope caller only", ""]
    if not callers:
        L.append("None.")
    else:
        L += [f"{len(callers)} pair reports. Their defect head is outside S0 and only a caller is "
              "inside S0, so they are not target or in-scope findings.", ""]
        for f, r in callers:
            L.append(f"- `{f['cand_id']}×{f['kernel']}`: `{r.get('head')}` — callers "
                     f"{[h['fn'] for h in (r.get('caller_scope_hit') or [])][:4]}")
    L.append("")

    blk = [f for f in fuzz if f.get("verdict") == "not_run"]
    if blk:
        L += ["## Candidates that could not be shaken", "",
              f"{len(blk)} were not shaken **because the harness could not express that candidate's race**. "
              "The \"No report\" above says nothing at all about "
              "these candidates - it is not that they did not reproduce but that **a reproduction could not be attempted.**", "",
              "```"]
        for f in blk:
            L.append(f"{f['cand_id']}×{f['kernel']}")
            for l in (f.get("limits") or []):
                L.append(f"    {l.get('kind')}: {str(l.get('why'))[:160]}")
        L += ["```", ""]

    if errored:
        L += ["## Not reproduced - the reason: a run failure", "",
              f"{len(errored)} **could not be shaken or could not be judged.** "
              "'It did not reproduce' cannot be said with these pairs - they have to be fixed and run "
              "again.", "", "```"]
        for f in errored:
            L.append(f"{f.get('cand_id')}×{f.get('kernel')}  "
                     f"{str(f.get('verdict_why') or '')[:220]}")
        L += ["```", ""]

    norc = sum(execution_stats(f).get("oracle_failed") or 0 for f in fuzz)
    if norc:
        L += ["## dmesg that could not be judged", "",
              f"the oracle **failed to run {norc} times.** For that many it is unknown whether a report fired - "
              "the numbers below have to be read under that premise. The reasons are in "
              "`4_fuzz/fuzz/dmesg/*.oracle.err`.", ""]
    oos = sum(len(f.get("out_of_scope_reports") or []) for f in fuzz)
    L += ["## Out-of-scope reports", "",
          f"{oos} of them. Most likely background noise, but **they are not thrown away** - the full text is "
          "in `4_fuzz/dmesg/`.", ""]

    L += ["## By stage", "",
          "```",
          f"S1  candidates -> sent down {len(jl(for_s2(rd)))} with a means of judging · "
          f"no means of verification {len(unver)} (1_llm/pool/unverifiable.jsonl)",
          f"S3  measured {len(reach)} · passed {sum(1 for r in reach if r['gate']=='pass')} · "
          f"order unconfirmed {sum(1 for r in reach if r.get('gate')=='order_unconfirmed')}",
          f"S4  candidate x kernel {len(fuzz)}"
          + (f" (partial reach {len(partial)})" if partial else "")
          + (f" · pairs taken although S3 DISCARDed them {len(_admitted)}"
             if _admitted else "")
          + f" · reported {len(rep)}"
          f" · crashed {len(crashed)}"
          f" · not reproduced {len(notrep)}"
          f" · not run {len(blk)}"
          f" · indeterminate {len(unjudged)}"
          f" (ran {len(notrep) - len(errored)} / run failed {len(errored)})"
          + (f" · no result {len(s4_missing['missing'])}"
             if s4_missing.get("missing") else "")
          + (f"    (of {len(s4_missing.get('targets') or [])} targets)"
             if s4_missing.get("missing") else ""),
          f"    {sum(execution_stats(f).get('run', 0) for f in fuzz)} seed executions"
          f" -> runs "
          f"{sum(execution_stats(f).get('executions') or execution_stats(f).get('run', 0) for f in fuzz)}"
          f" (including the per-kernel trial repeats)",
          f"    of those runs, the ones that drove the path "
          f"{sum(execution_stats(f).get('drove_path') or 0 for f in fuzz)} · "
          f"run failed "
          f"{sum(execution_stats(f).get('runner_failed', 0) for f in fuzz)}",
          "```", ""]

    _bs = rd / "4_fuzz/blocked_setup.json"
    if _bs.is_file():
        try:
            _bsd = json.loads(_bs.read_text())
        except Exception:
            _bsd = {}
        _bf = _bsd.get("failed") or []
        if _bf:
            L += ["## Folded because the facility was not ready", "",
                  f"{len(_bf)} of them. **Nothing could be measured on that kernel** - "
                  "it is not 'it did not reproduce' but 'a reproduction could not be attempted'.", ""]
            for _f in _bf:
                L.append(f"- `{_f.get('cand_id')}×{_f.get('kernel')}` — "
                         f"{_f.get('why')}")
            L += [""]

    _losses = []
    for _p, _lbl, _how in (
        (rd / "1_llm/pool/export/deferred.jsonl", "pushed past the S1 export limit",
         "it is handled as the next round's S1 input"),
        (rd / "2_gen/out/gen_prompts/skipped.jsonl", "dropped because S2 could not express it",
         "the harness language cannot write that procedure - `procs[].why` is the reason"),
        (rd / "3_test/gate/given_up.jsonl", "S3 used the feedback limit and gave up",
         "`why` is the last observation"),
        (rd / "2_gen/out/llm_failed.jsonl", "the S2 generation got no response",
         "`kind` is the reason (for connection it **can just be called again**)"),
        (rd / "1_llm/form/recheck_bundles.jsonl", "form dropped it at the format check",
         "`why` is the reason - it is the list of bundles to hunt again"),
    ):
        if not _p.is_file():
            continue
        _rows = jl(_p)
        if _p == rd / "3_test/gate/given_up.jsonl":
            _language = [r for r in _rows
                         if r.get("kind") == "harness_language_missing"]
            _rows = [r for r in _rows
                     if r.get("kind") != "harness_language_missing"]
            if _language:
                _losses.append((
                    "S3 harness language missing (pipeline gap, not a hypothesis failure)",
                    _language,
                    "the remote request cannot be represented by the current harness language",
                    _p.relative_to(rd)))
        if _rows:
            _losses.append((_lbl, _rows, _how, _p.relative_to(rd)))
    if _losses or s4_missing.get("missing"):
        L += ["## What fell out quietly", "",
              "these candidates are **in neither the results nor the reports.** All that is left is "
              "where they fell out - they were not thrown away but have not been handled yet.", ""]
        for _lbl, _rows, _how, _rel in _losses:
            _ids = [str(r.get("cand_id") or r.get("id") or "?") for r in _rows]
            L += [f"### {_lbl} - {len(_rows)}", "",
                  f"`{_rel}`. {_how}.", "",
                  "```", ", ".join(_ids[:40])
                  + (f"  ... and {len(_ids) - 40} more" if len(_ids) > 40 else ""),
                  "```", ""]
            _ws = collections.Counter(
                str(w) for r in _rows
                for w in ([p.get("why") for p in (r.get("procs") or [])]
                          or [r.get("why") or r.get("_why") or ""]) if w)
            for _w, _c in _ws.most_common(6):
                L.append(f"- the reason {_c} times  {_w[:160]}")
            if _ws:
                L.append("")
        if s4_missing.get("missing"):
            L += [f"### Pairs with no S4 result at all - {len(s4_missing['missing'])}", "",
                  "`4_fuzz/missing.json`. fuzz.sh could not write a result - "
                  "those pairs **have no verdict**. The server may have been left stopped "
                  "(`CONFIG_PANIC_TIMEOUT=0`, so on a panic the reboot loop cannot "
                  "bring it back). See the logs in `4_fuzz/`.", "",
                  "```", ", ".join(s4_missing["missing"][:40]), "```", ""]

    if unver:
        c = collections.Counter(r["_unverifiable"]["why"] for r in unver)
        L += ["## Candidates not sent down for want of a means of verification", "",
              f"{len(unver)} {dict(c)}. **They were not thrown away** - "
              "the full records are in `unverifiable/unverifiable.jsonl`. "
              "When a means of judging appears, they are taken out of there.", ""]

    (rd / "RESULT.md").write_text("\n".join(L), encoding="utf-8")
    print(f"→ {rd / 'RESULT.md'}")


def _link_rejudge_inputs(src, out):
    for name in ("1_llm", "2_gen", "3_test", "off_profile", "template", "unverifiable"):
        p = src / name
        if p.exists():
            (out / name).symlink_to(p.resolve(), target_is_directory=p.is_dir())
    for name in ("round.json", "tokens.jsonl"):
        p = src / name
        if p.is_file():
            (out / name).symlink_to(p.resolve())
    f4 = out / "4_fuzz"
    f4.mkdir()
    for name in ("mut", "reach_quality.json", "missing.json", "blocked_setup.json",
                 "lab_signatures.json", "scope_caches.json"):
        p = src / "4_fuzz" / name
        if p.exists():
            (f4 / name).symlink_to(p.resolve(), target_is_directory=p.is_dir())
    (f4 / "fuzz").mkdir()


def _legacy_background(raw, oracle4):
    import collections
    seen = collections.defaultdict(set)
    for f in raw:
        cid = f.get("cand_id")
        for key in ("in_scope_reports", "out_of_scope_reports", "background_reports"):
            for r in f.get(key) or []:
                cls = r.get("report_class") or ""
                if cls not in oracle4.FREQ_BG_CLASSES:
                    continue
                seen[oracle4.norm_head(r.get("head"))].add(cid)
    return {h: sorted(c) for h, c in seen.items() if len(c) >= oracle4.BG_MIN}


def _rejudge_stats(rows, oracle4, legacy=False):
    bg = _legacy_background(rows, oracle4) if legacy else {}
    target, background, in_scope, not_run, indeterminate = set(), set(), {}, set(), set()
    for f in rows:
        pair = f"{f.get('cand_id')}×{f.get('kernel')}"
        def old_why(r):
            if r.get("background_why") or str(r.get("variant")) == "baseline":
                return True
            cls = r.get("report_class") or ""
            eligible = cls == "kcsan" or (cls == "warning" and not r.get("target_hit"))
            return bool(eligible and bg.get(oracle4.norm_head(r.get("head"))))
        if legacy:
            tr = [r for r in (f.get("target_reports") or []) if not old_why(r)]
            br = [r for key in ("target_reports", "in_scope_reports", "background_reports")
                  for r in (f.get(key) or []) if old_why(r)]
            ins = [r for r in (f.get("in_scope_reports") or []) if not old_why(r)]
        else:
            tr = f.get("target_reports") or []
            br = f.get("background_reports") or []
            ins = f.get("in_scope_reports") or []
        if f.get("verdict") == "reported" and tr:
            target.add(pair)
        if br:
            background.add(pair)
        for r in ins:
            in_scope.setdefault(oracle4.report_signature(r), set()).add(pair)
        if f.get("verdict") == "not_run":
            not_run.add(pair)
        if f.get("verdict") == "unjudged":
            indeterminate.add(pair)
    return {"target": target, "background": background, "in_scope": in_scope,
            "not_run": not_run, "indeterminate": indeterminate}


def rejudge_round(src, out):
    src, out = pathlib.Path(src).resolve(), pathlib.Path(out).resolve()
    if not (src / "closed.json").is_file():
        raise SystemExit(f"the source round is not frozen: {src}")
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"the rejudge output is not empty: {out}")
    out.mkdir(parents=True, exist_ok=True)
    _link_rejudge_inputs(src, out)
    oracle4 = _orc()
    raw = [json.loads(p.read_text()) for p in sorted((src / "4_fuzz/fuzz").glob("*.json"))
           if p.name.count(".") == 2]
    bg = oracle4.frequent_heads(src / "4_fuzz")
    scope = oracle4.in_scope_fns()
    judged = []
    for d in raw:
        hp = src / "2_gen/harness" / f"{d.get('cand_id')}.json"
        h = json.loads(hp.read_text()) if hp.is_file() else {}
        rec = oracle4.rejudge_result(
            d, h, bg, scope, oracle4.kernel_prefixes(d.get("kernel")))
        (out / "4_fuzz/fuzz" / f"{d['cand_id']}.{d['kernel']}.json").write_text(
            json.dumps(rec, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        judged.append(rec)

    subprocess.run([sys.executable, ROOT / "bin/diagnose.py", "--round", out], check=True)
    subprocess.run([sys.executable, ROOT / "bin/round_meta.py", out], check=True)
    write_result(out)

    old, new = _rejudge_stats(raw, oracle4, legacy=True), _rejudge_stats(judged, oracle4)
    raw_target = {f"{f.get('cand_id')}×{f.get('kernel')}" for f in raw
                  if f.get("verdict") == "reported" and f.get("target_reports")}
    cmp = {
        "source": str(src), "output": str(out), "files": len(judged),
        "old": {"target_reports": len(old["target"]),
                "background": len(old["background"]),
                "in_scope_signatures": len(old["in_scope"]),
                "in_scope_pairs": len(set().union(*old["in_scope"].values()) if old["in_scope"] else set()),
                "not_run": len(old["not_run"]), "indeterminate": len(old["indeterminate"])},
        "new": {"target_reports": len(new["target"]),
                "background": len(new["background"]),
                "in_scope_signatures": len(new["in_scope"]),
                "in_scope_pairs": len(set().union(*new["in_scope"].values()) if new["in_scope"] else set()),
                "not_run": len(new["not_run"]), "indeterminate": len(new["indeterminate"])},
        "target_removed": sorted(old["target"] - new["target"]),
        "target_added": sorted(new["target"] - old["target"]),
        "raw_target_removed": sorted(raw_target - new["target"]),
        "in_scope": {k: sorted(v) for k, v in sorted(new["in_scope"].items())},
    }
    (out / "comparison.json").write_text(
        json.dumps(cmp, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    labels = (("target reports (pairs)", "target_reports"),
              ("background (pairs)", "background"),
              ("in-scope findings (head signatures / pairs)", "in_scope"),
              ("not_run", "not_run"), ("indeterminate", "indeterminate"))
    lines = ["", "## Stored-output rejudge comparison", "",
             "| item | old RESULT rules | head-v2 + leak-backtrace rules |",
             "|---|---:|---:|"]
    for label, key in labels:
        if key == "in_scope":
            a = f"{cmp['old']['in_scope_signatures']} / {cmp['old']['in_scope_pairs']}"
            b = f"{cmp['new']['in_scope_signatures']} / {cmp['new']['in_scope_pairs']}"
        else:
            a, b = cmp["old"][key], cmp["new"][key]
        lines.append(f"| {label} | {a} | {b} |")
    lines += ["", "Target pairs removed: "
              + (", ".join(f"`{x}`" for x in cmp["target_removed"]) or "none"), ""]
    lines += ["Raw stored target classifications removed: "
              + (", ".join(f"`{x}`" for x in cmp["raw_target_removed"]) or "none"), ""]
    with (out / "RESULT.md").open("a", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"→ rejudged {len(judged)} stored S4 results into {out}")
    return 0


def s0_ready():
    pend = [n for n in ("surface.jsonl", "out_of_scope_reach.jsonl", "surface_meta.json")
            if (PREP / (n + ".new")).exists()]
    if pend:
        raise SystemExit(
            "the S0 output candidates were not promoted: "
            + ", ".join(n + ".new" for n in pend)
            + "\n  a round is not run on a map that has not passed verification.\n"
              "  Run `bin/06_verify.sh --promote` in 0_Pipeline_Preparation.")
    if not (PREP / "surface.jsonl").exists():
        raise SystemExit("there is no 0_/surface.jsonl - S0 has to be run first")


def main():
    if SELECT == "-" and not os.environ.get("SELECT_ALL"):
        print("!! SELECT is empty - the round is not started.\n"
              "   The whole S0 scope is tens of thousands of xhigh hunt calls. Give the files to look at:\n"
              "     SELECT=fs/nfsd/nfs3xdr.c,fs/nfsd/nfs3proc.c python3 run.py\n"
              "   if the whole sweep is really wanted, pass SELECT_ALL=1 as well")
        return 2
    s0_ready()
    rd = resolve_round()
    tm = ensure_template(rd)
    try:
        os.environ.setdefault("CID_PREFIX", f"r{state(rd)['round']}-")
    except Exception:
        pass
    log(rd, f"=== round {state(rd)['round']} · triage template "
            f"{tm['template_version']} {tm['template_hash']} ===")
    steps = [("s1", run_s1), ("s2", run_s2), ("s3", run_s3), ("s4", run_s4),
             ("diag", run_diag),
             ("rederive", run_rederive)]
    _dr = closed_drift(rd)
    if _dr is not None:
        _nd = (len(_dr["added"]) + len(_dr["removed"]) + len(_dr["changed"])
               + int(_dr["template_hash_changed"]))
        print(f"!! round {state(rd)['round']} was closed at {_dr['closed_at']} "
              f"(output changes {_nd})")
        if _nd:
            for _k in ("changed", "added", "removed"):
                if _dr[_k]:
                    print(f"   {_k}: {len(_dr[_k])} for example: {_dr[_k][:3]}")
            if _dr["template_hash_changed"]:
                print(f"   template: {_dr['template_hash_then']} -> "
                      f"{_dr['template_hash_now']}")
            print("   the output of a closed round changed - RESULT would mix two different "
                  "points in time")
        print("   to run a new round, the next number has to appear in runs/. "
              "To open this round again, remove closed.json (the record is lost)")
        return 1
    for name, fn in steps:
        if is_done(rd, name):
            log(rd, f"{name} is already done - skipping it")
            continue
        if not fn(rd):
            log(rd, f"it stopped at {name}. Running the same command again carries it on")
            write_result(rd)
            return 1
    write_result(rd)
    mark(rd, "result", state="done", finished=now())
    log(rd, f"round {state(rd)['round']} done")
    freeze(rd)
    return 0


def check_rounds(paths=()):
    rc = 0
    rounds = [pathlib.Path(p) for p in paths] if paths else sorted(RUNS.glob("round-*"))
    for rd in rounds:
        if not rd.is_dir():
            continue
        dr = closed_drift(rd)
        if dr is None:
            print(f"  {rd.name}: it is not closed")
            continue
        nd = (len(dr["added"]) + len(dr["removed"]) + len(dr["changed"])
              + int(dr["template_hash_changed"]))
        nl = len(dr["log_added"]) + len(dr["log_changed"])
        if nd == 0:
            print(f"  {rd.name}: closed {dr['closed_at']} - the output is unchanged"
                  + (f" ({nl} log lines appended)" if nl else ""))
            continue
        rc = 1
        print(f"  {rd.name}: closed {dr['closed_at']} - **output changes {nd}**"
              + (f" · logs {nl}" if nl else ""))
        for k in ("changed", "added", "removed"):
            if dr[k]:
                print(f"    {k} {len(dr[k])}: {dr[k][:5]}")
        if dr["template_hash_changed"]:
            print(f"    template: {dr['template_hash_then']} -> "
                  f"{dr['template_hash_now']}")
    return rc


if __name__ == "__main__":
    if "--rejudge" in sys.argv[1:]:
        import argparse
        ap = argparse.ArgumentParser()
        ap.add_argument("--rejudge", required=True)
        ap.add_argument("--out", required=True)
        a = ap.parse_args()
        sys.exit(rejudge_round(a.rejudge, a.out))
    if "--check" in sys.argv[1:]:
        i = sys.argv.index("--check")
        sys.exit(check_rounds(sys.argv[i + 1:]))
    sys.exit(main())
