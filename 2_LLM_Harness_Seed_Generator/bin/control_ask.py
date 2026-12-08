# -*- coding: utf-8 -*-
""" - the **control-only call** for a reported pair.

When S4 produced a reported but that pair has no declared control (silent · cannot · invalid ·
exact-seed control), it asks once about that **one** pair. It does not run the whole generation again.

Input: the candidate record · the harness · the seed execution that produced the report · the field role table · the oracle kind
Output: {cand_id, control: {...} | null, cannot_why}   (schemas/control.json)

· The static check: it has to **differ in bytes** from the trigger and that seed has to **pass the checks**
  (that is, encode). If it fails, the reason is attached and it asks **once** more.
· If there is still none, the confirming run goes with 'no control' (the exact-seed harness alone).
· A control it gets is written into **the harness of the execution directory that produced that report** - the
  confirming run reads that file. The trigger bytes are not touched.
"""
import argparse
import datetime
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import control_oracle as CONTROL
import seed as S


def now():
    return datetime.datetime.now().astimezone().isoformat()


def _pair_bits(pair):
    cid, kern = str(pair).rsplit(".", 1)
    return cid, kern


def hit_dir(mut, pair, conf):
    cid, kern = _pair_bits(pair)
    src = (conf or {}).get("source_execution") or (conf or {}).get("source_mutation")
    if src:
        p = pathlib.Path(src)
        if p.is_dir():
            return p
    d = pathlib.Path(mut) / (cid + "." + kern)
    if (d / "0").is_dir():
        return d / "0"
    return None


def needs_confirm(r):
    return r.get("confirm") != "not applicable(sanitizer)" or bool(r.get("lab_also"))


def targets(rows, led=None):
    q = [str(x.get("pair")) for x in ((led or {}).get("confirm_queue") or [])
         if x.get("pair") and x.get("needs_control", True)]
    def _no_control(r):
        return (r.get("control_kind") != "declared"
                or (r.get("control_ran") is not None
                    and not (r.get("control_ran") or 0)))

    def _ran(r):
        _d = str(r.get("control") or "0/0").split("/")[-1].strip()
        n = int(r.get("control_runs") or (_d if _d.isdigit() else 0) or 0)
        return bool(n) and int(r.get("control_ran") or 0) >= n

    byp = {str(r.get("pair")): r for r in rows}
    cls = (led or {}).get("clusters") or []

    def _ask(r):
        pair = str(r.get("pair"))
        g = next((x for x in cls if pair in (x.get("pairs") or [])), None)
        if g and str(g.get("best") or "").startswith("signal only"):
            return False
        if r.get("basis") == "slab":
            return False
        mem = [byp.get(p) or {} for p in ((g or {}).get("pairs") or [pair])]
        if any(_ran(m) for m in mem):
            return False
        return _no_control(r)
    if q:
        return [r for r in rows if r.get("pair") in q and _ask(r)]
    return [r for r in rows if needs_confirm(r) and _ask(r)]


def _table(h):
    rows = []
    for i, st in enumerate(h.get("steps") or []):
        for it in (st.get("args") or []):
            rows.append("- steps[" + str(i) + "] `" + str(it.get("path"))
                        + "` = " + json.dumps(it.get("value"), ensure_ascii=False))
    for s in (h.get("slots") or []):
        rows.append("- slot `" + str(s) + "`")
    return rows


def _read(p):
    try:
        return json.loads(pathlib.Path(p).read_text())
    except Exception:
        return {}


def cmd_prompts(a):
    led = _read(a.ledger)
    rows = targets(led.get("rows") or [], led)
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    reask = {}
    if a.reask and pathlib.Path(a.reask).is_dir():
        for p in pathlib.Path(a.reask).glob("*.jsonl"):
            for l in p.read_text().splitlines():
                try:
                    r = json.loads(l)
                except ValueError:
                    continue
                if not r.get("ok"):
                    reask[r.get("pair")] = r
    n = 0
    for r in rows:
        pair = r["pair"]
        cid, kern = _pair_bits(pair)
        fz = pathlib.Path(a.mut).parent / "fuzz"
        conf = _read(fz / (pair + ".afile_confirm.json"))
        d = hit_dir(a.mut, pair, conf)
        if d is None:
            print("  !! " + pair + ": there is no reproduction material (execution directory)")
            continue
        hp, sp = d / "harness.json", d / "seed.json"
        if not hp.is_file() or not sp.is_file():
            print("  !! " + pair + ": " + str(hp) + " is missing")
            continue
        h, sd = _read(hp), _read(sp)
        res = _read(fz / (pair + ".json"))
        tr = (res.get("target_reports") or [])[:3]
        L = ["# write the **control execution** of " + pair, "",
             "this pair produced a **target report** in S4 (oracle: "
             + (", ".join(r.get("oracles") or []) or "?") + " · grade "
             + str(r.get("grade") or "?") + "). But there is no declared control, so the confirming "
             "run used the base S2 seed as its control, and the verdict now is **"
             + str(r.get("confirm") or "no confirming run") + "**.", ""]
        if r.get("confirm_why"):
            L += ["- the confirming run: " + str(r["confirm_why"]), ""]
        if r.get("lab_also"):
            L += ["- **the lab produces this signature too** - without a declared control 0/N this "
                  "pair cannot be confirmed.", ""]
        L += ["## the target report", "", "```json",
              json.dumps(tr, ensure_ascii=False, indent=1)[:4000], "```", "",
              "## the harness (the very one that produced this report)", "", "```json",
              json.dumps(h, ensure_ascii=False, indent=1)[:20000], "```", "",
              "## the seed (the trigger)", "", "```json",
              json.dumps(sd, ensure_ascii=False, indent=1)[:12000], "```", "",
              "## the axis that was shaken (what the trigger is)", "", "```json",
              json.dumps(h.get("mutation") or {}, ensure_ascii=False,
                         indent=1)[:4000], "```", "",
              "## the field role table (the fields that **are** in this seed)", ""]
        L += _table(h) or ["- none"]
        if pair in reask:
            L += ["", "## why the previous answer failed (it asks **once** more)", "",
                  "- " + str(reask[pair].get("why")), "",
                  "write it again with that fixed. If it cannot be fixed, it is `control: null` and "
                  "`cannot_why`."]
        L += ["", "## Answer", "",
              "If the trigger is a **repeat count**, write it as `step` and `repeat`. Give one line of JSON in the schema of `AGENTS.md`. `cand_id` is `"
              + pair + "`.", ""]
        (out / (pair + ".md")).write_text("\n".join(L), encoding="utf-8")
        n += 1
    print(" " + str(n) + " control questions -> " + str(out))
    return 0


def _ctl_pairs(c):
    return {k: c[k] for k in ("step", "args", "slots", "repeat", "why")
            if c.get(k) is not None}


_OKDIFF = re.compile(r"^(steps\[\d+\]\.(args(\.|$)|repeat$)|slots(\.|$)|_control$)")


def _diff_paths(a, b, p=""):
    if type(a) is not type(b):
        return [p or "."]
    if isinstance(a, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            q = f"{p}.{k}" if p else str(k)
            if k not in a or k not in b:
                out.append(q)
            else:
                out += _diff_paths(a[k], b[k], q)
        return out
    if isinstance(a, list):
        if len(a) != len(b):
            return [p or "."]
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out += _diff_paths(x, y, f"{p}[{i}]")
        return out
    return [] if a == b else [p or "."]


def check_answer(ans, h, sd):
    c = ans.get("control")
    if not c or not (CONTROL.ctl_map(c, "args", "path")
                     or CONTROL.ctl_map(c, "slots", "name")
                     or c.get("repeat") is not None):
        w = "no control was written"
        if ans.get("cannot_why"):
            w += ": " + str(ans.get("cannot_why"))
        return False, w, None
    h2 = json.loads(json.dumps(h))
    k = 0
    for o in (h2.get("oracle") or []):
        if (o.get("kind") or "") in CONTROL.CONTROL_KINDS:
            o["control"] = _ctl_pairs(c)
            k += 1
    if not k:
        return False, ("the oracle kind of this harness does not use a control "
                       + str([o.get("kind") for o in (h2.get("oracle") or [])])), None
    if not CONTROL.controls_of(h2):
        return False, ("the field name of the control is empty (args and slots are arrays of pairs)"), None
    nv, what = CONTROL.control_seed(h2, sd)
    nv2 = {x: v for x, v in nv.items() if x != "_control"}
    hc, hwhat = CONTROL.control_harness(h2)
    if hwhat:
        i = int(c.get("step", 0) or 0)
        st = (h.get("steps") or [])
        cur = int((st[i].get("repeat") if 0 <= i < len(st) else 1) or 1)
        r = int(c.get("repeat") or 0)
        if not (1 <= r < cur):
            return False, (f"the control's repeat count {r} is out of range - it has to be 1 or more "
                           f"and smaller than the trigger's ({cur})"), None
        what = what + hwhat
        bad = [x for x in _diff_paths(h2, hc) if not _OKDIFF.match(x)]
        if bad:
            return False, ("the control harness differs from the trigger somewhere: "
                           + " · ".join(bad[:6])), None
    bad = [x for x in _diff_paths(sd, nv2) if not _OKDIFF.match(x)]
    if bad:
        return False, ("the control seed differs from the trigger somewhere: "
                       + " · ".join(bad[:6])), None
    a = json.dumps(nv2, sort_keys=True, ensure_ascii=False)
    b = json.dumps(sd, sort_keys=True, ensure_ascii=False)
    if a == b and not hwhat:
        return False, ("the control seed is **byte for byte the same** as the trigger (what was changed: "
                       + (" · ".join(what) or "nothing") + ") - either the normal value is the same as the "
                       "trigger value or the field name is not in the seed"), None
    T, R = S.load()
    bad = S.check(T, R, (hc or h2), nv2, warn_out=[])
    if bad:
        return False, ("the control seed fails the static check (it does not encode): "
                       + " · ".join(bad)[:300]), None
    return True, "what was changed: " + " · ".join(what), h2


def cmd_check_one(a):
    p = pathlib.Path(a.answer)
    if not p.is_file():
        print("  !! preflight: there is no answer (" + str(p) + ")", file=sys.stderr)
        return 2
    try:
        ans = json.loads(p.read_text())
    except ValueError as e:
        print("  !! preflight: the answer is not JSON (" + str(e) + ")",
              file=sys.stderr)
        return 2
    for k in ("cand_id", "control", "cannot_why"):
        if k not in ans:
            print("  !! preflight: an answer that is not in the schema - the " + k + " field is missing",
                  file=sys.stderr)
            return 2
    print("  preflight: the answer has the right shape (" + str(ans.get("cand_id")) + " · "
          + ("has a control" if ans.get("control") else "cannot") + ")")
    return 0


def cmd_apply(a):
    src = pathlib.Path(a.answers)
    rows = []
    n = {"declared": 0, "cannot": 0, "rejected": 0, "bad": 0}
    for p in sorted(src.glob("*.json")):
        if p.name in ("run.json", "failures.jsonl") or p.name.endswith(".bad"):
            continue
        try:
            ans = json.loads(p.read_text())
        except ValueError:
            n["bad"] += 1
            continue
        pair = str(ans.get("cand_id") or p.stem)
        if "." not in pair:
            pair = p.stem
        fz = pathlib.Path(a.mut).parent / "fuzz"
        conf = _read(fz / (pair + ".afile_confirm.json"))
        d = hit_dir(a.mut, pair, conf)
        if d is None:
            n["bad"] += 1
            rows.append({"pair": pair, "ok": False, "why": "there is no reproduction material",
                         "at": now()})
            continue
        hp, sp = d / "harness.json", d / "seed.json"
        h, sd = _read(hp), _read(sp)
        ok, why, h2 = check_answer(ans, h, sd)
        if not ok:
            n["cannot" if not ans.get("control") else "rejected"] += 1
            rows.append({"pair": pair, "ok": False, "why": why,
                         "cannot_why": ans.get("cannot_why"), "at": now(),
                         "mut": str(d)})
            print("  x " + pair + ": " + why[:160])
            continue
        bak = hp.with_name("harness.pre-9-11-3.json")
        if not bak.is_file():
            bak.write_text(json.dumps(h, ensure_ascii=False, indent=1) + "\n",
                           encoding="utf-8")
        h2["control_declared"] = {
            "kinds": sorted({o.get("kind") for o in CONTROL.controls_of(h2)}),
            "by": " the control-only call", "at": now(), "changes": why}
        hp.write_text(json.dumps(h2, ensure_ascii=False, indent=1) + "\n",
                      encoding="utf-8")
        n["declared"] += 1
        rows.append({"pair": pair, "ok": True, "why": why, "at": now(),
                     "mut": str(d), "harness": str(hp)})
        print("  o " + pair + ": the control went in - " + why[:140])
    if a.out:
        o = pathlib.Path(a.out)
        o.parent.mkdir(parents=True, exist_ok=True)
        with o.open("a", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(": declared " + str(n["declared"]) + " · could not " + str(n["cannot"])
          + " · failed " + str(n["rejected"]) + " · unreadable "
          + str(n["bad"]))
    return 0


def cmd_targets(a):
    led = _read(a.ledger)
    for r in targets(led.get("rows") or [], led):
        print("\t".join([r["pair"], str(r.get("control_kind") or "none"),
                         str(r.get("confirm") or "no confirming run"),
                         "lab too" if r.get("lab_also") else "-"]))
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    s = ap.add_subparsers(dest="cmd", required=True)
    p = s.add_parser("targets")
    p.add_argument("--ledger", required=True)
    p = s.add_parser("prompts")
    p.add_argument("--ledger", required=True)
    p.add_argument("--mut", required=True)
    p.add_argument("--gen", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--reask", default="")
    p = s.add_parser("check-one")
    p.add_argument("answer")
    p = s.add_parser("apply")
    p.add_argument("--answers", required=True)
    p.add_argument("--mut", required=True)
    p.add_argument("--gen", required=True)
    p.add_argument("--out", default="")
    a = ap.parse_args(argv[1:])
    return {"targets": cmd_targets, "prompts": cmd_prompts,
            "check-one": cmd_check_one, "apply": cmd_apply}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
