#!/usr/bin/env python3
import argparse
import json
import pathlib
import shutil


def stage(reach):
    if reach.get("gate") == "pass" or reach.get("strong_signal"):
        return 5
    if reach.get("line_passed"):
        return 4
    if reach.get("order_passed"):
        return 3
    if reach.get("drove_path"):
        return 2
    return 1 if int(reach.get("reached_n") or 0) else 0


def attempts(adir):
    out = []
    for d in sorted(pathlib.Path(adir).glob("*/*")):
        p = d / "reach.json"
        if not p.is_file():
            continue
        try:
            out.append((stage(json.loads(p.read_text())), d, json.loads(p.read_text())))
        except (OSError, ValueError):
            continue
    return out


def restore(adir, gen, reach_path, cid):
    choices = attempts(adir)
    reach_path = pathlib.Path(reach_path)
    if reach_path.is_file():
        try:
            row = json.loads(reach_path.read_text())
            choices.append((stage(row), None, row))
        except (OSError, ValueError):
            pass
    if not choices:
        return {"restored": False, "stage": 0, "why": "no measured attempt"}
    score, src, reach = max(choices, key=lambda x: (x[0], x[1] is not None,
                                                     str(x[1] or "")))
    if src is not None:
        gen = pathlib.Path(gen)
        (gen / "harness").mkdir(parents=True, exist_ok=True)
        (gen / "seeds" / cid).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / "harness.json", gen / "harness" / f"{cid}.json")
        shutil.copyfile(src / "seed.json", gen / "seeds" / cid / "0001.json")
        if (src / "gen.json").is_file():
            (gen / "out/gen").mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src / "gen.json", gen / "out/gen" / f"{cid}.json")
        reach["restored_from"] = str(src)
    if score >= 4 and reach.get("gate") != "pass":
        reach["gate_before_best_restore"] = reach.get("gate")
        reach["gate"] = "order_unconfirmed"
        reach["order_unconfirmed"] = True
        reach["gate_why"] = ("best measured request reached the immutable trigger line, "
                             "but the expected function order was not confirmed")
    reach["best_stage"] = score
    reach_path.parent.mkdir(parents=True, exist_ok=True)
    reach_path.write_text(json.dumps(reach, ensure_ascii=False, indent=1) + "\n")
    return {"restored": src is not None, "stage": score,
            "source": str(src) if src else "current", "gate": reach.get("gate")}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("attempts"); ap.add_argument("gen"); ap.add_argument("reach")
    ap.add_argument("cid")
    a = ap.parse_args(argv)
    result = restore(a.attempts, a.gen, a.reach, a.cid)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("stage", 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
