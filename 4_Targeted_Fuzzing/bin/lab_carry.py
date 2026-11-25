#!/usr/bin/env python3
import json
import pathlib
import sys

KEYS = ("target_reports", "in_scope_reports", "reports",
        "background_reports", "out_of_scope_reports")


def heads(p):
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return {str(r["head"])[:110] for k in KEYS for r in (d.get(k) or [])
            if r.get("head")}


def image_of(fz, pair):
    p = fz / f"{pair}.json"
    try:
        st = (json.loads(p.read_text(encoding="utf-8")).get("_stamp") or {})
    except (OSError, ValueError):
        return "none:no-frozen-image"
    return str(st.get("fixture_reset") or "none:no-frozen-image")


def table(rd):
    dm, fz = rd / "4_fuzz/fuzz/dmesg", rd / "4_fuzz/fuzz"
    runs = []
    for p in sorted(dm.glob("*.baseline.class.json")):
        pair = p.name[:-len(".baseline.class.json")]
        allh = set()
        for q in dm.glob(f"{pair}.*.class.json"):
            allh |= heads(q)
        runs.append({"pair": pair, "kern": pair.rsplit(".", 1)[-1],
                     "img": image_of(fz, pair), "t": p.stat().st_mtime,
                     "base": heads(p), "all": allh})
    runs.sort(key=lambda r: r["t"])
    labs = {}
    for r in runs:
        labs.setdefault((r["kern"], r["img"]), []).append(r)
    for v in labs.values():
        for i, r in enumerate(v):
            r["prev"] = v[i - 1] if i else None
    sig = {}
    p = rd / "4_fuzz/lab_signatures.json"
    if p.is_file():
        sig = json.loads(p.read_text(encoding="utf-8"))
    rows = []
    for img, hs in sig.items():
        if str(img).startswith("_"):
            continue
        for head, pairs in hs.items():
            occ = []
            for pr in pairs:
                r = next((x for x in runs
                          if x["pair"] == pr and x["img"] == img), None)
                if r is None:
                    occ.append({"pair": pr, "prev": "?", "carried": None,
                                "reset": "?"})
                    continue
                pv = r.get("prev")
                occ.append({
                    "pair": pr,
                    "prev": pv["pair"] if pv else "",
                    "carried": bool(pv and head in pv["all"]),
                    "reset": ("recycle(the disk thrown away)+reboot+fx_reset"
                              if str(img).startswith("sha256:")
                              else "reboot+fx_reset (the disk stays)")})
            rows.append({"img": img, "head": head, "occ": occ,
                         "carried_all": bool(occ) and all(o["carried"]
                                                          for o in occ),
                         "verdict": ("carried over" if occ and all(o["carried"]
                                                           for o in occ)
                                     else ("mixed"
                                           if any(o["carried"] for o in occ)
                                           else "the lab's"))})
    return runs, labs, rows


def main(argv):
    if len(argv) < 2 or argv[1].startswith("-"):
        raise SystemExit("the round directory has to be given (for example runs/<round>)")
    rd = pathlib.Path(argv[1])
    runs, labs, rows = table(rd)
    print(f"== baselines {len(runs)} · labs (kernel x image) {len(labs)}")
    for (k, img), v in sorted(labs.items()):
        print(f"   {k} x {img[:26]} - {len(v)} pairs")
    print()
    print("signature | image | baseline | the previous pair | reverting | verdict")
    for r in sorted(rows, key=lambda x: (x["verdict"], x["head"])):
        prevs = " · ".join((o["prev"] or "(the lab's first pair)") for o in r["occ"])
        print(" | ".join([r["head"][:60], r["img"][:20],
                          " · ".join(o["pair"] for o in r["occ"]),
                          prevs, r["occ"][0]["reset"] if r["occ"] else "?",
                          r["verdict"]]))
    n_c = sum(1 for r in rows if r["verdict"] == "carried over")
    n_m = sum(1 for r in rows if r["verdict"] == "mixed")
    print()
    print(f"== signatures {len(rows)} - carried over {n_c} · mixed {n_m} · "
          f"the lab's {len(rows) - n_c - n_m}")
    doc = {"at": __import__("datetime").datetime.now().astimezone().isoformat(),
           "_why": " - per lab signature, 'did the previous pair produce the same head line'. "
                   "Carried over does not count as the lab reporting it too (it is state the previous pair left).",
           "labs": [{"kernel": k, "image": i, "pairs": [r["pair"] for r in v]}
                    for (k, i), v in sorted(labs.items())],
           "rows": rows}
    out = rd / "4_fuzz/lab_carryover.json"
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8")
    print(f"→ {out}")
    if "--write" in argv:
        p = rd / "4_fuzz/lab_signatures.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        car = {}
        for r in rows:
            for o in r["occ"]:
                if o["carried"]:
                    car.setdefault(r["img"], {}).setdefault(
                        r["head"], []).append(o["pair"])
        d["_carried"] = car
        d["_carried_why"] = (" - the head line that fired in this pair's baseline **was already "
                             "produced by the pair that ran right before it**. It is state the previous pair left, so "
                             "it is not counted as a basis for 'the lab produces it by itself' "
                             "(`lab_sig_map` takes it out). The record is not removed.")
        p.write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n",
                     encoding="utf-8")
        print(f"   --write: wrote `_carried` ({sum(len(v) for h in car.values() for v in h.values())} places)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
