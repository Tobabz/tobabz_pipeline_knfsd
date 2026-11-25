#!/usr/bin/env python3
"""**A slab confirmation is counted only when that cluster's cache grows again.**

**Any one cache** meeting the conditions in one run is not a reproduction -
a different cache can grow on each confirming run, and the cluster's signature cache
may not be in the top list then. So one slab run of a confirming run is counted only when **that
cluster's signature cache** meets these three conditions:

  (1) it grew with the repeat count (`grows_with_repeat`)
  (2) it stayed after the cache reclaim (`survives_reclaim` - if it could not be read, it is not held against it)
  (3) the **inner control** of that cache is within the allowed noise (`|control_delta| <= noise`)

That cache has to be an **in-scope dedicated cache** `bin/scope_caches.py` took from the
kernel source (the same rule as for a leak's place). Another cache growing is only
recorded and not counted.

    python3 bin/slab_count.py count --round runs/<round> --pair <pair> \\
        --kernel kasan --leakslab <leakslab.json>
    python3 bin/slab_count.py recount --round runs/<round> --pair <pair> \\
        --kernel kasan --write
"""
import argparse
import datetime
import json
import pathlib
import sys

NOISE = 2


def _read(p):
    try:
        return json.loads(pathlib.Path(p).read_text(errors="replace"))
    except (OSError, ValueError):
        return {}


def scope_caches(rd):
    p = pathlib.Path(rd) / "4_fuzz/scope_caches.json"
    if not p.is_file():
        return None
    return set(_read(p).get("caches") or [])


def report_caches(rd, cid, kern):
    d = _read(pathlib.Path(rd) / "4_fuzz/fuzz" / f"{cid}.{kern}.json")
    out = set()
    for key in ("target_reports", "in_scope_reports", "reports"):
        for r in (d.get(key) or []):
            for c in (r.get("caches") or []):
                if c.get("cache"):
                    out.add(str(c["cache"]))
    return out


def targets(rd, cid, kern):
    sc = scope_caches(rd)
    if sc is None:
        return None
    return sorted(report_caches(rd, cid, kern) & sc)


def judge(ls, tgts, noise=NOISE):
    if tgts is None:
        return {"counted": False, "unmeasured": True, "targets": [],
                "caches": [], "no_target": False, "noise_allowed": noise,
                "_rule": "there is no list of in-scope dedicated caches "
                         "(4_fuzz/scope_caches.json) - bin/scope_caches.py "
                         "makes it. What could not be measured is not counted as 0."}
    rows = ls.get("caches") or []
    det = []
    for name in sorted(tgts):
        r = next((x for x in rows if x.get("cache") == name), None)
        if r is None:
            det.append({"cache": name, "counted": False,
                        "why": "it did not grow above the allowed noise (it is not in the leak_slab list)"})
            continue
        grows = bool(r.get("grows_with_repeat"))
        surv = r.get("survives_reclaim")
        ctl = abs(int(r.get("control_delta") or 0))
        ok = grows and surv is not False and ctl <= noise
        det.append({"cache": name, "counted": bool(ok),
                    "delta_n1": r.get("delta_n1"), "delta_n2": r.get("delta_n2"),
                    "control_delta": r.get("control_delta"),
                    "delta_after_reclaim": r.get("delta_after_reclaim"),
                    "survives_reclaim": surv,
                    "why": "" if ok else " · ".join(filter(None, [
                        "" if grows else "it did not grow with the repeat count",
                        "" if surv is not False else "it did not stay after the reclaim",
                        "" if ctl <= noise else f"the inner control grew by {ctl}"]))})
    return {"counted": any(d["counted"] for d in det),
            "targets": sorted(tgts), "caches": det,
            "no_target": not tgts,
            "noise_allowed": noise,
            "_rule": " - it is counted only when that cluster's in-scope dedicated cache meets the three conditions"}


def per_run_files(rd, cid, kern, run=""):
    d = pathlib.Path(rd) / "4_fuzz/confirm/fuzz"
    pat = f"{cid}.{kern}.leakslab.{run}.*.json" if run \
        else f"{cid}.{kern}.leakslab.*.json"
    return sorted(d.glob(pat))


def recount(rd, cid, kern, write=False):
    rd = pathlib.Path(rd)
    tg = targets(rd, cid, kern)
    rec_p = rd / "4_fuzz/fuzz" / f"{cid}.{kern}.afile_confirm.json"
    rec = _read(rec_p)
    n = int(rec.get("trigger_runs") or 3)
    files = per_run_files(rd, cid, kern, str(rec.get("confirm_run") or ""))
    runs = []
    if files:
        for p in files:
            r = judge(_read(p), tg)
            r["from"] = p.name
            runs.append(r)
    else:
        last = rd / "4_fuzz/confirm/fuzz" / f"{cid}.{kern}.leakslab.json"
        for i in range(1, n + 1):
            if i == n and last.is_file():
                r = judge(_read(last), tg)
                r["from"] = last.name
            else:
                r = {"counted": False, "uncountable": True,
                     "targets": tg, "caches": [],
                     "why": "the leakslab of that run was overwritten - it cannot be counted"}
            r["i"] = i
            runs.append(r)
    counted = sum(1 for r in runs if r.get("counted"))
    unc = 0 if not tg else sum(1 for r in runs if r.get("uncountable"))
    out = {"pair": f"{cid}.{kern}", "targets": tg, "runs": len(runs),
           "counted": counted, "uncountable": unc, "no_target": not tg,
           "per_run": runs, "_rule": ""}
    if write and rec:
        rec["slab_confirm"] = dict(rec.get("slab_confirm") or {},
                                   runs=len(runs), counted=counted,
                                   uncountable=unc, targets=tg,
                                   rule="")
        rec["slab_uncountable"] = bool(unc)
        rec["slab_no_target"] = not tg
        if rec.get("basis") == "slab":
            rec["trigger_reported"] = counted
        rec["_slab_recount"] = {
            "at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "by": "bin/slab_count.py", "rule": "",
            "was": (rec.get("slab_confirm") or {}).get("reported")}
        rec_p.write_text(json.dumps(rec, ensure_ascii=False, indent=1) + "\n",
                         encoding="utf-8")
        out["written"] = str(rec_p)
    return out


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    s = ap.add_subparsers(dest="cmd", required=True)
    for name in ("count", "recount"):
        p = s.add_parser(name)
        p.add_argument("--round", required=True)
        p.add_argument("--pair", required=True)
        p.add_argument("--kernel", required=True)
        if name == "count":
            p.add_argument("--leakslab", required=True)
        else:
            p.add_argument("--write", action="store_true")
    a = ap.parse_args(argv[1:])
    if a.cmd == "count":
        r = judge(_read(a.leakslab), targets(a.round, a.pair, a.kernel))
        print(json.dumps(r, ensure_ascii=False))
        return 0 if r["counted"] else 1
    r = recount(a.round, a.pair, a.kernel, a.write)
    print(json.dumps(r, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
