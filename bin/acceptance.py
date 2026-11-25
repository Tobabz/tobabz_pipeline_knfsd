#!/usr/bin/env python3
"""The report ledger. For each pair it reads the present state from **the files the stages left**,
gathers them, and picks the queue of pairs that need a confirming run.

    python3 bin/acceptance.py --round <round> --reported-ledger

The ledger is not written by hand - it reads only the stage output under `runs/<round>/`.
"""
import argparse
import os
import datetime
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RUNS = pathlib.Path(os.environ.get("RUNS_DIR") or ROOT / "runs")












































GRADES = ("target function", "target file")


def cand_files(rd):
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
        f = ((r.get("location") or {}).get("file") or "")
        cid = str(r.get("cand_id") or "")
        out[cid] = f
        if "-" in cid:
            out[cid.split("-", 1)[1]] = f
    for cid, f in evicted(rd).items():
        out.setdefault(cid, f)
    return out


def evicted(rd):
    out = {}
    p = pathlib.Path(rd) / "1_llm/pool/evicted.jsonl"
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        cid = str(r.get("cand_id") or "")
        out[cid] = r.get("location") or ""
        if "-" in cid:
            out[cid.split("-", 1)[1]] = r.get("location") or ""
    return out


def s0_prefixes():
    try:
        import importlib.util
        p = ROOT / "0_Pipeline_Preparation" / "bin" / "scopelib.py"
        sp = importlib.util.spec_from_file_location("_scopelib", str(p))
        m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
        return tuple(m.prefixes(str(ROOT / "0_Pipeline_Preparation")))
    except Exception:
        return ()


def in_scope_file(f):
    try:
        import importlib.util
        p = ROOT / "0_Pipeline_Preparation" / "bin" / "scopelib.py"
        sp = importlib.util.spec_from_file_location("_scopelib_acc", str(p))
        m = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(m)
        return bool(m.ok(str(ROOT / "0_Pipeline_Preparation"), str(f or "")))
    except Exception:
        return True


def lab_sig_map(rd):
    p = pathlib.Path(rd) / "4_fuzz/lab_signatures.json"
    if not p.is_file():
        return {}
    try:
        d = json.loads(p.read_text())
    except Exception:
        return {}
    car = d.get("_carried") or {}
    out = {}
    for k, v in d.items():
        if str(k).startswith("_"):
            continue
        hs = {}
        for head, pairs in (v or {}).items():
            keep = [x for x in pairs
                    if x not in ((car.get(k) or {}).get(head) or [])]
            if keep:
                hs[head] = keep
        out[k] = hs
    return out


_RE_IN = re.compile(r"\bin ([A-Za-z_][A-Za-z0-9_.]*)")
_RE_RIP = re.compile(r"RIP: [0-9a-f]+:([A-Za-z_][A-Za-z0-9_.]*)")
_RE_RACE = re.compile(r"data-race in (.+)$")
_NOT_FN = {"range", "the", "a"}


def _mod_frames(r, n=2):
    sh = r.get("scope_hit") or []
    names = [(x.get("fn") if isinstance(x, dict) else str(x)) for x in sh]
    seen, out = set(), []
    for f in (r.get("frames") or []):
        if f in names and f not in seen:
            seen.add(f)
            out.append(f)
    if not out:
        out = [x for x in names if x]
    return out[:n]


_RE_PATH_HEAD = re.compile(r"\b(?:req|resp|request|response)\.")


def _norm_pred(s):
    return " ".join(_RE_PATH_HEAD.sub("", str(s or "")).split())


def scope_caches(rd):
    p = pathlib.Path(rd) / "4_fuzz/scope_caches.json"
    if not p.is_file():
        return set()
    try:
        return set((json.loads(p.read_text()) or {}).get("caches") or [])
    except Exception:
        return set()


def leak_where(r, dedi):
    fr = _mod_frames(r)
    if fr:
        return ("backtrace", ">".join(fr))
    cs = [c for c in (r.get("caches") or []) if c.get("grows_with_repeat")]
    if not cs:
        cs = list(r.get("caches") or [])
    names = sorted({str(c.get("cache")) for c in cs})
    hit = [c for c in names if c in dedi]
    if hit:
        return ("dedicated cache", ",".join(hit))
    return (None, "only shared or other-subsystem caches grew (%s)" % ",".join(names))


def sig_of(r):
    k = str(r.get("oracle_kind") or "sanitizer")
    head = str(r.get("head") or "")
    if k == "assert":
        return "ASSERT:" + _norm_pred(r.get("predicate") or head)
    if k in ("probe", "inject", "log"):
        where = (r.get("attach")
                 or ("step%s" % r.get("step") if r.get("step") is not None
                     else ""))
        return "%s:%s@%s" % (k.upper(), r.get("predicate") or head, where)
    if k in ("leak", "leak_slab"):
        fr = _mod_frames(r)
        if fr:
            return "LEAK:" + ">".join(fr)
        cs = sorted({str(c.get("cache")) for c in (r.get("caches") or [])
                     if c.get("grows_with_repeat")})
        if not cs:
            cs = sorted({str(c.get("cache")) for c in (r.get("caches") or [])})
        return "SLAB:" + ",".join(cs)
    if "KCSAN" in head:
        m = _RE_RACE.search(head)
        if m:
            fns = sorted(x.strip().split("+")[0].strip()
                         for x in m.group(1).split(" / "))
            return "KCSAN:" + " / ".join(fns)
    m = _RE_IN.search(head)
    if m and m.group(1) not in _NOT_FN:
        pre = head[:m.start()].replace("BUG:", "").strip(" :")
        return "%s in %s" % (pre, m.group(1))
    rip = _RE_RIP.search(str(r.get("text") or ""))
    mods = _mod_frames(r)
    rip_fn = rip.group(1) if rip else (mods[0] if mods else "?")
    return "OOPS:" + ">".join([rip_fn] + mods)


def evidence_of(rd, cid):
    out = []
    fz = rd / "4_fuzz/fuzz"
    if not fz.is_dir():
        return out
    _LAB = lab_sig_map(rd)
    _pre = "r" + str(rd.name).split("-")[-1] + "-"
    _cid = cid if str(cid).startswith(_pre) else _pre + str(cid)
    for p in sorted(fz.glob(f"{_cid}.*.json")):
        bits = p.name.split(".")
        if len(bits) != 3 or bits[1] not in ("kasan", "kcsan", "kmsan"):
            continue
        try:
            d = json.loads(p.read_text())
        except Exception:
            continue
        if d.get("verdict") != "reported":
            continue
        st = d.get("_stamp") or {}
        tr = d.get("target_reports") or []
        cf = d.get("afile_confirm") or {}
        _cfp = p.with_name(p.name[:-5] + ".afile_confirm.json")
        if _cfp.is_file():
            try:
                cf = json.loads(_cfp.read_text()) or cf
            except Exception:
                pass
        ok = [r for r in tr
              if (r.get("oracle_kind") or "sanitizer") != "sanitizer"]
        san = [r for r in tr
               if (r.get("oracle_kind") or "sanitizer") == "sanitizer"]
        grades = sorted({str(r.get("grade")) for r in tr if r.get("grade")})
        _sig = _LAB.get(str(st.get("fixture_reset") or "none:no-frozen-image")) or {}
        _lab_also = any(str(r.get("head") or "")[:110] in _sig for r in tr)
        _san_only = bool(tr) and not ok
        _conf = cf.get("verdict") or ("no confirming run" if cf is None or not cf
                                      else None)
        _running = bool(cf) and (cf.get("verdict") == "running"
                                 or (cf.get("confirm_done") is False))
        if _running:
            _conf = "the confirming run is running"
        _san_why = ""
        _cbdir = rd / "4_fuzz/confirm/fuzz/dmesg"
        _cb = _cbdir / f"{_cid}.{bits[1]}.baseline.class.json"
        _cbs = sorted(_cbdir.glob(f"{_cid}.{bits[1]}.baseline.*.class.json"))
        _cbh = set()
        for _p in ([_cb] if _cb.is_file() else []) + _cbs:
            try:
                _cbd = json.loads(_p.read_text()) or {}
            except Exception:
                _cbd = {}
            for _k in ("target_reports", "in_scope_reports", "reports",
                       "background_reports", "out_of_scope_reports"):
                for _r in (_cbd.get(_k) or []):
                    if _r.get("head"):
                        _cbh.add(str(_r["head"])[:110])
        _stages = 0
        _s = str(cf.get("confirm_run") or "")
        if len(_s) >= 15 and _s[8:9] == "T":
            _since = (f"{_s[0:4]}-{_s[4:6]}-{_s[6:8]}T"
                      f"{_s[9:11]}:{_s[11:13]}:{_s[13:15]}")
            _crj = (rd / "4_fuzz/confirm/fuzz"
                    / f"{_cid}.{bits[1]}.confirm_runs.jsonl")
            if _crj.is_file():
                for _l in _crj.read_text(errors="replace").splitlines():
                    if not _l.strip():
                        continue
                    try:
                        _rr = json.loads(_l)
                    except ValueError:
                        continue
                    if _rr.get("run"):
                        if str(_rr["run"]) == _s:
                            _stages += 1
                    elif str(_rr.get("at") or "")[:19] >= _since:
                        _stages += 1
        _base_short = bool(_stages and len(_cbs) < _stages)
        _base_dirty = any(str(r.get("head") or "")[:110] in _cbh for r in tr)
        _own_base_clean = bool((_cb.is_file() or _cbs)
                               and not _base_dirty and not _base_short)
        _fresh_clean = bool(
            cf.get("per_run_reboot") and _own_base_clean
            and cf.get("basis") != "slab"
            and (cf.get("notraffic_runs") or 0) > 0
            and not (cf.get("notraffic_reported") or 0))
        if _san_only and cf and not _running:
            _w = []
            _unst = ""
            _trn = cf.get("trigger_runs") or 0
            _trk = cf.get("trigger_reported") or 0
            if _trn and 0 < _trk < _trn:
                _unst = "%d/%d" % (_trk, _trn)
            elif not _trn or _trk < _trn:
                _w.append("the reproduction failed(the trigger %s/%s)"
                          % (cf.get("trigger_reported"), cf.get("trigger_runs")))
            if cf.get("notraffic_reported"):
                _w.append("it fired under no traffic too (the lab produces it)")
            elif ((cf.get("notraffic_runs") or 0)
                  < (cf.get("trigger_runs") or 3)):
                _w.append("ran only %s/%s of the no-traffic runs"
                          % (cf.get("notraffic_runs") or 0,
                             cf.get("trigger_runs") or 3))
            if not _own_base_clean:
                _w.append("that head line is in its own baseline" if _base_dirty
                          else ("the phase copies are %d/%d - that phase's baseline was not seen"
                                % (len(_cbs), _stages) if _base_short
                                else "that confirming run has no baseline of its own"))
            if not any(r.get("grade") or r.get("target_hit") or r.get("scope_hit")
                       for r in tr):
                _w.append("the report is not in scope")
            _conf = ("not confirmed" if _w
                     else ("confirmed(unstable %s)" % _unst if _unst else "confirmed"))
            _san_why = " · ".join(_w)
        if not _san_only and cf and not _running:
            _w = []
            _unst = ""
            _trn = cf.get("trigger_runs") or 0
            _trk = cf.get("trigger_reported") or 0
            if _trn and 0 < _trk < _trn:
                _unst = "%d/%d" % (_trk, _trn)
            elif not _trn or _trk < _trn:
                _w.append("the reproduction failed(the trigger %s/%s)"
                          % (cf.get("trigger_reported"), cf.get("trigger_runs")))
            if cf.get("control_reported"):
                _w.append("the control produced it")
            elif (cf.get("control_ran") is not None
                  and (cf.get("control_ran") or 0) < (cf.get("control_runs") or 0)):
                _w.append("the control could not be run")
            elif cf.get("control_ran") is None:
                pass
            if cf.get("notraffic_reported"):
                _w.append("it fired under no traffic too (the lab produces it)")
            elif cf.get("basis") == "slab":
                pass
            elif ((cf.get("notraffic_runs") or 0)
                  < (cf.get("trigger_runs") or 3)):
                _w.append("ran only %s/%s of the no-traffic runs"
                          % (cf.get("notraffic_runs") or 0,
                             cf.get("trigger_runs") or 3))
            if _unst and not _own_base_clean:
                _w.append("its own baseline is not clean" if _base_dirty
                          else ("the phase copies are %d/%d - that phase's baseline was not seen"
                                % (len(_cbs), _stages) if _base_short
                                else "that confirming run has no baseline of its own"))
            _conf = ("not confirmed" if _w
                     else ("confirmed(unstable %s)" % _unst if _unst else "confirmed"))
            _san_why = " · ".join(_w)
        if _lab_also and str(_conf).startswith("confirmed") and not _san_only:
            if not ((cf.get("control_kind") == "declared"
                     and not cf.get("control_reported")) or _fresh_clean):
                _conf = "not confirmed(the lab reports it too - there is no declared control)"
        _proc_now = bool(cf) and bool(
            cf.get("per_run_reboot") and cf.get("reset") and cf.get("order")
            and cf.get("control_ran") is not None)
        if cf and not _proc_now and not _running \
                and _conf not in ("no confirming run",):
            _conf = "pending(an old procedure)"
            _san_why = " · ".join(filter(None, [
                "" if cf.get("per_run_reboot") else "it is not reverted per run",
                "" if cf.get("reset") else "the reverting field is empty",
                "" if cf.get("order") else "the order field is empty",
                "" if cf.get("control_ran") is not None
                else "whether the control really ran is not written down"])) or "an old procedure"
        if (cf and not _running and cf.get("basis") == "afile"
                and cf.get("per_run_reboot") and not cf.get("confirm_run")):
            _conf = "pending(an old record - the AFILE bin)"
            _san_why = ("it is a run that emptied AFILE at every phase - the trigger is "
                        "at most 1/N and the 0/N of the earlier phase was erased")
        if cf and not _running and cf.get("basis") == "slab":
            if cf.get("slab_no_target"):
                _conf = "signal only(no location)"
            elif cf.get("slab_uncountable"):
                _conf = "pending(an old record - the slab cache)"
                _san_why = ("the leakslab of that run was overwritten, so the cluster's caches cannot be counted "
                            " - it is a place to run again")
        if cf and not _running and (cf.get("notraffic_reported") or 0) and any(
                str(h).startswith(("PROBE", "LOG"))
                for h in (cf.get("notraffic_heads") or [])):
            _conf = "not confirmed(it fired under no traffic too - the lab produces it)"
            _san_why = ("the no-traffic window: "
                        + "; ".join(str(h) for h in
                                    (cf.get("notraffic_heads") or []))[:200])
        _lsk = (cf.get("leak_same_key") or []) if cf else []
        if _lsk and not _running and not (_san_only                                          or cf.get("sanitizer_only")):
            _lph = [str(x.get("phase")) for x in _lsk]
            _lhalf = all(str(x.get("kind")) == "B2" for x in _lsk)
            _lhw = "half " if _lhalf else ""
            if "no traffic" in _lph:
                _conf = "not confirmed(it fired %sunder no traffic too - the lab produces it)" % _lhw
            elif "control" in _lph:
                _conf = "not confirmed(it fired %sunder the control too)" % _lhw
            else:
                _conf = "not confirmed(it fired %sunder alone too)" % _lhw
            _san_why = " · ".join(
                "the same signature as the trigger was left in %s %s(%s)"
                % (x.get("phase"), x.get("i"), x.get("kind"))
                for x in _lsk)[:200]
        _ssk = ((cf.get("slab_confirm") or {}).get("skipped") or 0) if cf else 0
        if cf and str(cf.get("basis")) not in ("slab", "none"):
            _ssk = 0
        if cf and not _running and ((cf.get("unmeasured") or 0)
                                    or cf.get("unjudged_phases")
                                    or cf.get("notraffic_unmeasured")
                                    or _ssk):
            _conf = "pending(not measured - a place to run again)"
            _unjp = cf.get("unjudged_phases") or {}
            _san_why = ("not measured in %s phases: %s"
                        % ((cf.get("unmeasured") or sum(
                            len(v) for v in _unjp.values()) or _ssk),
                           "; ".join((cf.get("unmeasured_why") or [])
                                     + (["skipped the slab phase %d - %s"
                                         % (_ssk,
                                            (cf.get("slab_confirm") or {})
                                            .get("skipped_why") or "")]
                                        if _ssk else [])
                                     + ["no traffic %s" % x for x in
                                        (cf.get("notraffic_unmeasured") or [])
                                        if ("no traffic %s" % x) not in
                                        (cf.get("unmeasured_why") or [])]
                                     or [
                               "%s %s could not be judged(unjudged)"
                               % (k, "·".join(str(x) for x in v))
                               for k, v in sorted(_unjp.items())])[:200]))
        _lk = [r for r in tr
               if str(r.get("oracle_kind") or "") in ("leak", "leak_slab")]
        _where = [leak_where(r, scope_caches(rd)) for r in _lk]
        _has_where = any(w[0] for w in _where)
        if (_lk and len(_lk) == len(tr) and not _has_where
                and str(_conf).startswith("confirmed")):
            _conf = "signal only(no location)"
        if san and "target function" not in grades:
            grades = ["target function"] + grades
        _declared_now = False
        _srcm = str(cf.get("source_mutation") or "")
        if _srcm:
            _hp = pathlib.Path(_srcm) / "harness.json"
            try:
                _hj = json.loads(_hp.read_text()) if _hp.is_file() else {}
            except Exception:
                _hj = {}
            for _o in (_hj.get("oracle") or []):
                _c = _o.get("control") or {}
                if _c.get("args") or _c.get("slots") or _c.get("repeat") is not None:
                    _declared_now = True
        _sigs = sorted({sig_of(r) for r in tr})
        _caches = sorted({str(c.get("cache"))
                          for r in tr for c in (r.get("caches") or [])
                          if c.get("grows_with_repeat")})
        out.append({
            "pair": f"{_cid}.{bits[1]}", "kernel": bits[1],
            "cand_id": _cid, "sigs": _sigs, "slab_caches": _caches,
            "oracles": sorted({str(r.get("oracle_kind") or "sanitizer") for r in tr}),
            "grades": grades,
            "grade": next((g for g in GRADES if g in grades), None),
            "disk": ("a new image"
                     if str(st.get("fixture_reset") or "").startswith("sha256:")
                     else "an old disk"),
            "confirm": _conf,
            "lab_also": _lab_also,
            "fresh_clean": _fresh_clean,
            "own_baseline_clean": _own_base_clean,
            "procedure": ("present" if _proc_now else ("old" if cf else "")),
            "san_only": _san_only,
            "declared_now": bool(_declared_now),
            "leak_where": [list(w) for w in _where],
            "control_ran": cf.get("control_ran"),
            "reset": cf.get("reset") or "",
            "order": cf.get("order") or "",
            "per_run": ("per run" if cf.get("per_run_reboot")
                        else ("per pair" if cf else "")),
            "confirm_why": (cf.get("why") or "") if ok else "",
            "control_kind": cf.get("control_kind"),
            "basis": cf.get("basis"),
            "trigger": (f"{cf.get('trigger_reported')}/{cf.get('trigger_runs')}"
                        if cf.get("trigger_runs") else None),
            "control": ("slab not measured" if cf.get("basis") == "slab"
                        else (f"{cf.get('control_reported')}/{cf.get('control_runs')}"
                              if cf.get("control_runs") else None)),
            "control_evidence": (
                ("the control inside leak_slab - the cluster caches counted %s/%s (%s)"
                 % ((cf.get("slab_confirm") or {}).get("counted"),
                    cf.get("trigger_runs"),
                    ",".join((cf.get("slab_confirm") or {}).get("targets") or [])
                    or "no cache that can be counted"))
                if cf.get("basis") == "slab" and (cf.get("slab_confirm") or {}).get("rule")
                else ("the control inside leak_slab was quiet %s/%s"
                      % (cf.get("trigger_reported"), cf.get("trigger_runs"))
                      if cf.get("basis") == "slab" and cf.get("trigger_runs")
                      else "")),
            "notraffic": ("slab not measured" if cf.get("basis") == "slab"
                          else (f"{cf.get('notraffic_reported')}/{cf.get('notraffic_runs')}"
                                if cf.get("notraffic_runs") else None)),
            "harness_alone": ("slab not measured" if cf.get("basis") == "slab"
                              else (f"{cf.get('harness_alone')}/"
                                    f"{cf.get('harness_alone_runs')}"
                                    if cf.get("harness_alone_runs") else None)),
            "baseline_overlap": bool(cf.get("baseline_overlap")),
            "not_confirmed_why": (
                "" if str(_conf).startswith("confirmed") else
                ("no location - " + "; ".join(w[1] for w in _where if not w[0])
                 if _conf == "signal only(no location)"
                 else ("no confirming run" if not cf
                       else (_san_why if _san_why
                             else ("the reproduction failed(the trigger < N/N)"
                 if (cf.get("trigger_runs")
                     and (cf.get("trigger_reported") or 0)
                         < (cf.get("trigger_runs") or 0))
                 else ("the control could not be run"
                       if (cf.get("control_ran") is not None
                           and cf["control_ran"] < (cf.get("control_runs") or 0))
                       else ("the control produced it" if (cf.get("control_reported") or 0) > 0
                       else ("the lab reports it too" if _lab_also else "other")))))))),
            "file": (cand_files(rd).get(_cid)
                     or cand_files(rd).get(str(cid)) or ""),
            "grade_why": ("no location (a leak that fired on a slab count - there is no allocation stack)"
                          if _caches and not grades else ""),
            "how": "only the verdict was written again" if d.get("judge_note") else "a measurement",
            "lab_version": st.get("lab_version"),
            "stamp_kept": st.get("stamp_kept") or None,
            "at": d.get("at"),
        })
    return out


def reported_ledger(rd):
    fz = rd / "4_fuzz/fuzz"
    cids = set()
    for p in sorted(fz.glob("*.json")):
        bits = p.name.split(".")
        if len(bits) != 3 or bits[1] not in ("kasan", "kcsan", "kmsan"):
            continue
        try:
            if (json.loads(p.read_text()) or {}).get("verdict") == "reported":
                cids.add(bits[0])
        except Exception:
            continue
    rows = []
    for cid in sorted(cids):
        rows += evidence_of(rd, cid)
    for r in rows:
        r["last_verdict"] = "reported"
    _have = {r["pair"] for r in rows}
    _ev = evicted(rd)
    _prev = rd / "4_fuzz/reported_ledger.json"
    if _prev.is_file():
        try:
            _pr = (json.loads(_prev.read_text()) or {}).get("rows") or []
        except Exception:
            _pr = []
        for r in _pr:
            pair = str(r.get("pair") or "")
            cid = pair.split(".")[0]
            if not pair or pair in _have or cid in _ev:
                continue
            _vp = fz / (pair + ".json")
            _v = None
            if _vp.is_file():
                try:
                    _v = (json.loads(_vp.read_text()) or {}).get("verdict")
                except Exception:
                    _v = None
            _pr = dict(r, from_prev=True,
                       last_verdict=(f"{_v}(measured again)" if _v
                                     else "no verdict file"))
            if _pr.get("basis") == "slab":
                _pr["control"] = "slab not measured"
                _pr.setdefault("control_evidence",
                               "the control inside leak_slab was quiet %s/%s"
                               % (str(_pr.get("trigger") or "?/?").split("/")[0],
                                  str(_pr.get("trigger") or "?/?").split("/")[-1]))
            rows.append(_pr)
            _have.add(pair)
    rows.sort(key=lambda r: str(r.get("pair")))
    return rows


def cluster_ids(rd):
    if rd is None:
        return {}
    p = pathlib.Path(rd) / "4_fuzz/cluster_ids.json"
    if not p.is_file():
        return {}
    try:
        return (json.loads(p.read_text()) or {}).get("clusters") or {}
    except Exception:
        return {}


def assign_cluster_ids(out, reg):
    if not reg:
        for i, g in enumerate(out, 1):
            g["cluster"] = "G%02d" % i
        return out
    taken, used = {}, set()
    for g in out:
        best, sc = None, 0
        for num, e in sorted(reg.items()):
            if num in used:
                continue
            n = (len(set(g["sigs"]) & set(e.get("sigs") or [])) * 2
                 + len(set(g["pairs"]) & set(e.get("pairs") or [])))
            if n > sc:
                best, sc = num, n
        if best:
            used.add(best)
            taken[id(g)] = best
    nxt = max([int(str(n)[1:]) for n in reg if str(n)[1:].isdigit()] or [0]) + 1
    for g in out:
        num = taken.get(id(g))
        if not num:
            num = "G%02d" % nxt
            nxt += 1
        g["cluster"] = num
        rep = (reg.get(num) or {}).get("rep")
        if rep and rep in g["pairs"]:
            g["rep"] = rep
    out.sort(key=lambda g: g["cluster"])
    return out


def save_cluster_ids(rd, cls):
    reg = cluster_ids(rd)
    live = set()
    for g in cls:
        e = reg.setdefault(g["cluster"], {})
        e["sigs"] = sorted(set(e.get("sigs") or []) | set(g["sigs"]))
        e["pairs"] = sorted(g["pairs"])
        e["rep"] = e.get("rep") or g["rep"]
        e.pop("closed", None)
        live.add(g["cluster"])
    for num, e in reg.items():
        if num not in live:
            e["closed"] = True
    p = pathlib.Path(rd) / "4_fuzz/cluster_ids.json"
    p.write_text(json.dumps(
        {"_why": " - a cluster number is fixed. The number of a cluster that is gone is "
                 "left as closed and not used again (a new cluster takes the next number).",
         "clusters": reg}, ensure_ascii=False, indent=1) + chr(10),
        encoding="utf-8")
    return reg


def fold_sigs(rows, rd=None):
    _PREF = s0_prefixes()
    parent = {}

    def find(x):
        while parent.get(x, x) != x:
            x = parent[x]
        return x

    def join(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    by_sig = {}
    for r in rows:
        parent.setdefault(r["pair"], r["pair"])
        for s in (r.get("sigs") or ["?" + r["pair"]]):
            if s in by_sig:
                join(r["pair"], by_sig[s])
            else:
                by_sig[s] = r["pair"]
    groups = {}
    for r in rows:
        groups.setdefault(find(r["pair"]), []).append(r)

    def filled(r):
        return sum(1 for k in ("trigger", "control", "notraffic",
                               "harness_alone", "control_kind", "grade")
                   if r.get(k))

    out = []
    for i, (_k, rs) in enumerate(sorted(groups.items()), 1):
        confs = [r.get("confirm") for r in rs]
        _cs = [c or "no confirming run" for c in confs]
        best = next(
            (w for w in ("confirmed",) if w in _cs),
            next((c for c in _cs if str(c).startswith("confirmed(unstable")),
                 next((c for c in _cs if str(c).startswith("pending")),
                      next((w for w in ("signal only(no location)",) if w in _cs),
                           next((c for c in _cs
                                 if str(c).startswith("not confirmed")),
                                next((c for c in _cs
                                      if c == "the confirming run is running"),
                                     sorted(set(_cs))[0]))))))
        files = sorted({r.get("file") or "?" for r in rs})
        out.append({
            "cluster": "G%02d" % i,
            "pairs": [r["pair"] for r in rs],
            "sigs": sorted({s for r in rs for s in (r.get("sigs") or [])}),
            "oracles": sorted({o for r in rs for o in (r.get("oracles") or [])}),
            "grade": next((r.get("grade") for r in rs if r.get("grade")), None),
            "best": best,
            "lab_also": any(r.get("lab_also") for r in rs),
            "rep": max(rs, key=filled)["pair"],
            "why": (max(rs, key=filled).get("not_confirmed_why") or ""),
            "grades": sorted({r.get("grade") for r in rs if r.get("grade")}),
            "files": files,
            "in_scope": (any(in_scope_file(f) for f in files if f != "?")
                         if _PREF else True),
        })
    return assign_cluster_ids(out, cluster_ids(rd))


MIN_PER_RUN = 3.5


def confirm_minutes(r, n=3):
    phases = 4 if (r.get("control_kind") == "declared"
                   and not r.get("san_only")) else 3
    return int(round(phases * n * MIN_PER_RUN))


def confirm_queue(rows, clusters=None):
    cls = clusters if clusters is not None else fold_sigs(rows)
    byp = {r["pair"]: r for r in rows}

    def _filled(r):
        return sum(1 for k in ("trigger", "control", "notraffic",
                               "harness_alone", "control_kind", "grade")
                   if r.get(k))

    def _changed(r):
        if (r.get("control_kind") == "declared"
                and not (r.get("control_ran") or 0)):
            return "a declared control came in but has not been run yet"
        if r.get("declared_now") and r.get("control_kind") != "declared":
            return "a declared control came into the reproduction material (that run went with the control before the mutation)"
        if str(r.get("confirm") or "").startswith("pending"):
            return "it is a record that cannot be counted under the present rules (" + str(r["confirm"]) + ")"
        return ""

    out = []
    for g in cls:
        if g["best"] == "confirmed":
            continue
        if g["best"] == "the confirming run is running":
            continue
        mem = [byp.get(p) or {"pair": p} for p in g["pairs"]]
        fresh = [r for r in mem if r.get("procedure") != "present"]
        why = []
        if fresh:
            r = max(fresh, key=_filled)
            why.append("it has not run under the present procedure yet "
                       + ("a record of an old procedure" if r.get("procedure") == "old"
                          else "no confirming run") + ")")
        else:
            ch = [(x, _changed(x)) for x in mem]
            ch = [(x, w) for x, w in ch if w]
            if not ch:
                continue
            r, w = ch[0]
            why.append("the observation changed: " + w)
        why.append("the cluster verdict " + str(g["best"]))
        if g.get("lab_also"):
            why.append("the lab reports it too")
        out.append({"pair": r.get("pair") or g["rep"], "cluster": g["cluster"],
                    "of_pairs": g["pairs"], "why": " · ".join(why),
                    "minutes": confirm_minutes(r),
                    "confirm": r.get("confirm"),
                    "needs_control": any(
                        o not in ("sanitizer",) for o in (g.get("oracles") or [])),
                    "control_kind": r.get("control_kind")})
    return out












def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--round", required=True)
    ap.add_argument("--reported-ledger", action="store_true",
                    help="the ledger of every report pair and the confirming-run queue")
    a = ap.parse_args(argv[1:])
    rd = RUNS / a.round
    rows = reported_ledger(rd)
    cls = fold_sigs(rows, rd)
    q = confirm_queue(rows, cls)
    p = rd / "4_fuzz/reported_ledger.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(
        {"at": datetime.datetime.now().astimezone().isoformat(),
         "_why": "one table of the basis of every report pair. What to confirm is `confirm_queue` "
                 "- one representative per cluster that has no confirmed configuration (no confirming run · "
                 "signal only(no location) · not confirmed · the lab reports it too).",
         "rows": rows, "clusters": cls, "confirm_queue": q},
        ensure_ascii=False, indent=1) + chr(10), encoding="utf-8")
    save_cluster_ids(rd, cls)
    hdr = ("pair", "cluster", "the last verdict", "oracle", "grade", "the control used", "reproduction",
           "control", "times the control ran", "no traffic", "alone", "lab too", "verdict", "procedure",
           "why it is not confirmed", "scope", "slab cache", "reverting")
    print(" | ".join(hdr))
    for r in rows:
        cf = r.get("control_kind") or "none"
        if r.get("control_evidence"):
            cf = cf + " · " + r["control_evidence"]
        if r.get("san_only"):
            cf = (cf + " (written only)") if r.get("control_kind") else "none"
        _g = next((g["cluster"] for g in cls if r["pair"] in g["pairs"]), "-")
        _pf = s0_prefixes()
        print(" | ".join([
            r["pair"], _g, str(r.get("last_verdict") or "reported"),
            ",".join(r.get("oracles") or []) or "-",
            r.get("grade") or (r.get("grade_why") or "-"), cf,
            str(r.get("trigger") or "-"), str(r.get("control") or "-"),
            ("slab not measured" if r.get("basis") == "slab"
             else (f"{r.get('control_ran')}/"
                   f"{str(r.get('control') or '0/0').split('/')[-1]}"
                   if r.get("control_ran") is not None else "not written down")),
            str(r.get("notraffic") or "-"),
            str(r.get("harness_alone") or "-"),
            "yes" if r.get("lab_also") else "-",
            str(r.get("confirm") or "no confirming run"),
            r.get("procedure") or "-",
            r.get("not_confirmed_why") or "-",
            ("in scope" if (_pf and str(r.get("file") or "").startswith(_pf))
             else "out of scope"),
            ",".join(r.get("slab_caches") or []) or "-",
            (r.get("per_run") or "-")
            + (" · " + r["order"] if r.get("order") else "")]))
    print("")
    print("cluster | pair | signature | the strongest basis | representative | scope")
    for g in cls:
        print(" | ".join([g["cluster"], " · ".join(g["pairs"]),
                          " ; ".join(s[:60] for s in g["sigs"]),
                          str(g["best"]), g["rep"],
                          "in scope" if g["in_scope"] else "out of scope"]))
    print("")
    print(f"  clusters {len(cls)}")
    print(f"  report pairs {len(rows)} · to confirm {len(q)} -> {p}")
    for x in q:
        print(f"    {x['pair']}  ({x['why']}; the verdict now {x['confirm']})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
