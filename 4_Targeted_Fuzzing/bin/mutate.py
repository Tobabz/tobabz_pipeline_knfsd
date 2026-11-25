#!/usr/bin/env python3
"""The variant generator. **It knows nothing of the server** - it takes a harness and a seed and gives a list of variants.






What to shake and what to fix is set by 4_. It is not set again here.

  fixed   prog · proc · the number of steps · the order · the identities · how the handle is obtained
  shaken (0) **the strategy S2 gave** (harness.mutation) - the only axis that knows the candidate, and it runs first
        (1) the seed values (only a field whose role is not filled by the harness)
        (2) slots (the lock owner bytes)
        (3) repeat (a race candidate)

  (1)-(3) **know nothing of the candidate.** With the strategy empty, sweeping them all is everything, and then the
  budget goes first to fields that have nothing to do with the hypothesis, and an axis the hypothesis needs may never run.

The single source for the roles is `HARNESS_FILLS` in `2_/bin/seed.py` and `xdr/field_roles.json`.
Writing the list again here would split the two, and a split one shakes a field the harness has to fill and
**breaks by itself the premise S3 passed.**

The order is deterministic. The random part is last and even that is on a fixed seed - if "which variant it fired on"
does not reproduce, a report does not become material.
"""
import argparse
import copy
import json
import os
import pathlib
import random
import sys

HERE = pathlib.Path(__file__).resolve().parent
S4 = HERE.parent
ROOT = S4.parent
S2 = pathlib.Path(os.environ.get("S2", ROOT / "2_LLM_Harness_Seed_Generator"))
sys.path.insert(0, str(S2 / "bin"))
import seed as SD

U32, U64 = (1 << 32) - 1, (1 << 64) - 1
I32 = (1 << 31) - 1

def ints(spec):
    t = (spec.get("type") or "").lower()
    if "64" in t:
        hi = U64 if "u" in t else (1 << 63) - 1
    else:
        hi = U32 if "u" in t else I32
    out = [0, 1, hi, hi - 1, hi // 2]
    if "u" not in t:
        out += [-1, -hi - 1]
    return out


def seed_paths(T, R, prog, proc):
    out = {}
    for p, spec in T.arg_paths(prog, proc).items():
        try:
            role = SD.role_of(R, prog, proc, p, T)
        except SD.Bad:
            continue
        if role in SD.HARNESS_FILLS:
            continue
        out[p] = (spec, role)
    return out


def values_for(spec, cur):
    kind = spec.get("kind")
    dom = spec.get("domain")
    if dom:
        return [("enum", v) for v in sorted(dom)]
    if kind == "bool" or isinstance(cur, bool):
        return [("bool", True), ("bool", False)]
    if kind == "builtin":
        return [("int", v) for v in ints(spec)]
    if kind == "string":
        mx = spec.get("max") or 1024
        return [("str", ""), ("str", "A"), ("str", "A" * min(mx, 1024)),
                ("str", "ÿĀ"), ("str", "A" * 1)]
    if kind in ("varopaque", "fixopaque", "opaque"):
        mx = min(spec.get("max") or 1024, 1024)
        out = [("bytes", ""), ("bytes", "00"), ("bytes", "ff" * 1),
               ("bytes", "41" * mx)]
        if kind == "varopaque" and mx > 1:
            out.append(("bytes", "41" * (mx - 1)))
        return out
    return []


def repeat_patch(harness, i, v):
    steps = harness.get("steps") or []
    for b, rb in enumerate(harness.get("repeat_blocks") or []):
        if int(rb.get("from", -1)) <= i <= int(rb.get("to", -2)):
            if int(rb.get("times") or 1) == v:
                return None, None
            return ({"repeat_blocks": {str(b): {"times": v}}},
                    f"repeat_blocks[{b}].times = {v} (steps[{i}] is inside that block "
                    f"- it was moved to the block's rounds. Originally {rb.get('times')})")
    g = (steps[i].get("overlap") or "") if i < len(steps) else ""
    members = [i] if not g else [k for k, st in enumerate(steps)
                                 if (st.get("overlap") or "") == g]
    if all((steps[k].get("repeat") or 1) == v for k in members):
        return None, None
    patch = {"steps": {str(k): {"repeat": v} for k in members}}
    cont = harness.get("contend") or []
    hit = [j for j, c in enumerate(cont) if c.get("at") in members]
    if hit:
        patch["contend"] = {str(j): {"repeat": v} for j in hit}
    if len(members) > 1:
        what = (f"steps{members}.repeat = {v} (the whole overlap group {g!r}, "
                f"originally {[steps[k].get('repeat') or 1 for k in members]})")
    else:
        what = f"steps[{i}].repeat = {v} (originally {steps[i].get('repeat') or 1})"
    return patch, what


def strategy(harness, sd):
    m = harness.get("mutation") or {}
    out = []
    for ax in (m.get("axes") or []):
        kind = ax.get("kind")
        why = ax.get("why") or ""
        for v in (ax.get("values") or []):
            if kind == "repeat":
                patch, what = repeat_patch(harness, ax["step"], v)
                if patch is None:
                    continue
                out.append({"what": [f"[strategy] {what}", why],
                            "seed": copy.deepcopy(sd),
                            "harness_patch": patch})
            elif kind == "slot":
                nm = ax["slot"]
                if (sd.get("slots") or {}).get(nm) == v:
                    continue
                nv = copy.deepcopy(sd)
                nv["slots"][nm] = v
                out.append({"what": [f"[strategy] slots.{nm} = {v!r}", why],
                            "seed": nv, "harness_patch": {}})
            elif kind == "field":
                blk, i, pth = ax.get("block") or "steps", ax["step"], ax["path"]
                try:
                    cur = sd[blk][i]["args"].get(pth)
                except Exception:
                    continue
                if cur == v:
                    continue
                nv = copy.deepcopy(sd)
                nv[blk][i]["args"][pth] = v
                out.append({"what": [f"[strategy] {blk}[{i}].{pth} = {v!r} (originally {cur!r})", why],
                            "seed": nv, "harness_patch": {}})
    return out


REPEAT_LADDER = (8, 32, 64, 128, 256)


def variants(harness, sd, T, R, limit, rng_seed=0, random_fill=True,
             random_only=False, repeat_times=None):
    blocks = [("steps", harness.get("steps") or [], sd.get("steps") or []),
              ("teardown", harness.get("teardown") or [], sd.get("teardown") or [])]

    def fields():
        for blk, hs, ss in blocks:
            for i, (h, s) in enumerate(zip(hs, ss)):
                try:
                    if h.get("ops"):
                        sp = SD.op_seed_paths(T, R, h["ops"],
                                              (s or {}).get("args") or {})
                    else:
                        sp = seed_paths(T, R, h.get("prog"), h.get("proc"))
                except Exception:
                    continue
                args = (s or {}).get("args") or {}
                for p, (spec, role) in sorted(sp.items()):
                    cur = args.get(p)
                    if isinstance(cur, str) and cur.startswith("$"):
                        continue
                    yield blk, i, p, spec, role, cur

    def one(blk, i, p, v, what):
        nv = copy.deepcopy(sd)
        nv[blk][i]["args"][p] = v
        return {"what": [what], "seed": nv, "harness_patch": {}}

    g_enum = [one(blk, i, p, v, f"{blk}[{i}].{p} = {v!r} (enum, role={role}, originally {cur!r})")
              for blk, i, p, spec, role, cur in fields()
              for how, v in values_for(spec, cur) if how == "enum" and v != cur]

    g_bool = [one(blk, i, p, v, f"{blk}[{i}].{p} = {v!r} (bool, role={role}, originally {cur!r})")
              for blk, i, p, spec, role, cur in fields()
              for how, v in values_for(spec, cur) if how == "bool" and v != cur]

    g_slot = []
    names = sorted((sd.get("slots") or {}))
    for nm in names:
        for lbl, hexv in (("an empty owner", ""), ("1 byte", "41"),
                          ("a long owner(32B)", "41" * 32),
                          ("the declared maximum owner(1024B)", "41" * 1024),
                          ("a zero owner(8B)", "00" * 8)):
            if sd["slots"][nm] == hexv:
                continue
            nv = copy.deepcopy(sd)
            nv["slots"][nm] = hexv
            g_slot.append({"what": [f"slots.{nm} = {lbl}"], "seed": nv,
                           "harness_patch": {}})
    if len(names) >= 2:
        nv = copy.deepcopy(sd)
        for nm in names[1:]:
            nv["slots"][nm] = nv["slots"][names[0]]
        g_slot.append({"what": [f"making the slots {names} all the same as {names[0]}"],
                       "seed": nv, "harness_patch": {}})

    g_blk = []
    for b, rb in enumerate(harness.get("repeat_blocks") or []):
        cur = int(rb.get("times") or 1)
        for tm in (5, 20, 50, 200):
            if tm == cur:
                continue
            g_blk.append({
                "what": [f"repeat_blocks[{b}].times = {tm} (originally {cur}) - "
                         f"steps[{rb.get('from')}..{rb.get('to')}] as one block"],
                "seed": copy.deepcopy(sd),
                "harness_patch": {"repeat_blocks": {str(b): {"times": tm}}}})

    g_rep = []
    for rep in (5, 20, 50, 200):
        for i in range(len(harness.get("steps") or [])):
            patch, what = repeat_patch(harness, i, rep)
            if patch is None:
                continue
            g_rep.append({"what": [what], "seed": copy.deepcopy(sd),
                          "harness_patch": patch})

    g_edge = [one(blk, i, p, v,
                  f"{blk}[{i}].{p} = {v!r} ({how}, role={role}, originally {cur!r})")
              for blk, i, p, spec, role, cur in fields()
              for how, v in values_for(spec, cur)
              if how in ("int", "str", "bytes") and v != cur]

    g_strat = strategy(harness, sd)

    g_time = []
    for _i, _h in enumerate(harness.get("steps") or []):
        _act = _h.get("action")
        if _act not in ("wait", "open"):
            continue
        _cur = int(_h.get("repeat") or 1)
        for _v in ([1, 3, 10, 30] if _act == "wait" else [2, 4, 8]):
            if _v == _cur:
                continue
            g_time.append({
                "what": [f"[time] steps[{_i}].repeat = {_v} "
                         + ("(wait seconds - the window of the server's timers, expiries and GC)" if _act == "wait"
                            else "(the number of connections to open - concurrent connections)")
                         + f", originally {_cur}"],
                "seed": copy.deepcopy(sd),
                "harness_patch": {"steps": {str(_i): {"repeat": _v}}}})
    _race = (harness.get("contend") or harness.get("repeat_blocks")
             or any((s or {}).get("overlap") for s in harness.get("steps") or []))
    if _race or len(harness.get("steps") or []) >= 2:
        _gap0 = int(((harness.get("timing") or {}).get("gap_ms")) or 0)
        for _v in ((1, 5, 25, 100) if _race else (5, 50, 250)):
            if _v == _gap0:
                continue
            g_time.append({
                "what": [f"[time] timing.gap_ms = {_v} (a {_v}ms gap between steps - "
                         f"it widens the overlap window, originally {_gap0})"],
                "seed": copy.deepcopy(sd),
                "harness_patch": {"timing": {"gap_ms": _v}}})

    out = [] if random_only else [
        {"what": ["the baseline - the original seed as it is"], "seed": copy.deepcopy(sd),
         "harness_patch": {}}]
    seen = set()
    g_budget = []
    if repeat_times:
        for i in range(len(harness.get("steps") or [])):
            patch, what = repeat_patch(harness, i, int(repeat_times))
            if patch is None:
                continue
            g_budget.append({"what": [f"[budget] {what}"], "seed": copy.deepcopy(sd),
                             "harness_patch": patch})
    for g in ((g_budget, g_time) if random_only else
              (g_budget, g_strat, g_time, g_blk, g_enum, g_bool, g_slot,
               g_rep, g_edge)):
        for v in g:
            key = json.dumps([v["seed"], v["harness_patch"]], sort_keys=True,
                             default=str)
            if key in seen:
                continue
            seen.add(key)
            out.append(v)
    n_strat = 0 if random_only else len(g_strat)
    n_det = len(out)

    rng = random.Random(rng_seed)
    pool = [] if not random_fill else [
            (blk, i, p, values_for(spec, cur))
            for blk, i, p, spec, role, cur in fields()
            if values_for(spec, cur)]
    while pool and len(out) < limit:
        picks = rng.sample(pool, rng.randint(2, min(4, len(pool))))
        nv = copy.deepcopy(sd)
        what = []
        for blk, i, p, vs in picks:
            _how, v = rng.choice(vs)
            nv[blk][i]["args"][p] = v
            what.append(f"{blk}[{i}].{p} = {v!r}")
        out.append({"what": ["a random combination (rng_seed=%d)" % rng_seed] + what,
                    "seed": nv, "harness_patch": {}})

    truncated = len(out) > limit
    out = out[:limit]
    for n, v in enumerate(out):
        v["n"] = n
    if truncated and limit < n_det:
        sys.stderr.write(
            f"warning: only {limit} of the {n_det} deterministic axes are run - the later axes were cut\n")
    if limit <= n_strat:
        sys.stderr.write(
            f"warning: there are {n_strat} S2 strategy axes but the budget is {limit} - the strategy was cut\n")
    return out


def apply_patch(harness, patch):
    h = copy.deepcopy(harness)
    for i, upd in (patch.get("steps") or {}).items():
        h["steps"][int(i)].update(upd)
    for i, upd in (patch.get("contend") or {}).items():
        h["contend"][int(i)].update(upd)
    for i, upd in (patch.get("repeat_blocks") or {}).items():
        h["repeat_blocks"][int(i)].update(upd)
    return h


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("harness")
    ap.add_argument("seed")
    ap.add_argument("--out", help="the variants into this directory as n/{seed,harness,what}.json")
    ap.add_argument("--limit", type=int, default=400, help="the variant limit (400 by default)")
    ap.add_argument("--rng-seed", type=int, default=0)
    ap.add_argument("--random-only", action="store_true",
                    help="makes only the random ones (+--repeat-times), leaving out the baseline and the deterministic axes - "
                         "the extra batch for when time budget is left")
    ap.add_argument("--n-offset", type=int, default=0,
                    help="shifts the variant numbers by this much (so batches do not share a number "
                         "- the log of fuzz.sh points at a variant by its number)")
    ap.add_argument("--repeat-times", type=int, default=None,
                    help="puts the variants with the overlap count raised to this value first (KCSAN)")
    ap.add_argument("--no-random", action="store_true",
                    help="turns the random combination axis off - only the deterministic axes (the baseline, enum, bool, slots, repeat and boundary values)")
    ap.add_argument("--list", action="store_true", help="prints only what it would change")
    a = ap.parse_args(argv[1:])

    harness = json.loads(pathlib.Path(a.harness).read_text())
    sd = json.loads(pathlib.Path(a.seed).read_text())
    T, R = SD.load()
    vs = variants(harness, sd, T, R, a.limit, a.rng_seed,
                  random_fill=(not a.no_random) or a.random_only,
                  random_only=a.random_only, repeat_times=a.repeat_times)
    if a.n_offset:
        for v in vs:
            v["n"] += a.n_offset

    if a.list or not a.out:
        nstrat = sum(1 for v in vs if any("[strategy]" in w for w in v["what"]))
        print(f"{len(vs)} variants (the limit {a.limit}, rng_seed {a.rng_seed}, "
              f"S2 strategy {nstrat})")
        for v in vs:
            print(f"  {v['n']:4d}  {' | '.join(v['what'])[:120]}")
        return 0

    root = pathlib.Path(a.out)
    if root.is_dir():
        import shutil as _sh
        _sh.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    bad = 0
    for v in vs:
        d = root / str(v["n"])
        d.mkdir(exist_ok=True)
        h = apply_patch(harness, v["harness_patch"])
        why = SD.check(T, R, h, v["seed"])
        (d / "what.json").write_text(json.dumps(
            {"n": v["n"], "what": v["what"], "harness_patch": v["harness_patch"],
             "static_check": why or None}, ensure_ascii=False, indent=1) + "\n")
        if why:
            bad += 1
            continue
        (d / "seed.json").write_text(json.dumps(v["seed"], ensure_ascii=False, indent=1) + "\n")
        (d / "harness.json").write_text(json.dumps(h, ensure_ascii=False, indent=1) + "\n")
    nstrat = sum(1 for v in vs if any("[strategy]" in w for w in v["what"]))
    print(f"{len(vs)} variants -> {root}   of those **{nstrat} S2 strategy** · "
          f"that can be sent {len(vs)-bad} · failed the static check {bad} "
          f"(the reasons were kept in what.json)")
    if not (harness.get("mutation") or {}).get("axes"):
        print("  !! the harness has no mutation strategy - only the general axes run (a sweep that knows nothing of the candidate)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
