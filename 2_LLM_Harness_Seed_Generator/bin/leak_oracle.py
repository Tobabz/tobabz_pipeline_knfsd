#!/usr/bin/env python3
"""Judge kmemleak scans against the candidate's target functions."""
import argparse
import json
import os
import pathlib
import re
import sys


HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PREP = ROOT / "0_Pipeline_Preparation" / "evidence"
OBJ = re.compile(r"^unreferenced object (0x[0-9a-f]+) \(size (\d+)\):")
CRC = re.compile(r"^\s*backtrace \(crc ([0-9a-f]+)\):")
FRAME = re.compile(r"^\s*(?:\[<[^>]*>\]\s*)?([A-Za-z_][A-Za-z0-9_.]*)\+0x")


def specs_of(harness):
    return [row for row in harness.get("oracle") or []
            if (row.get("kind") or "") == "leak"]


def parse_kmemleak(text):
    out, current = [], None
    for line in (text or "").splitlines():
        match = OBJ.match(line)
        if match:
            if current:
                out.append(current)
            current = {"addr": match.group(1), "size": int(match.group(2)),
                       "crc": None, "frames": []}
            continue
        if current is None:
            continue
        match = CRC.match(line)
        if match:
            current["crc"] = match.group(1)
            continue
        match = FRAME.match(line)
        if match:
            current["frames"].append(match.group(1))
    if current:
        out.append(current)
    for row in out:
        row["key"] = row["crc"] or "|".join(row["frames"][:8]) or "?"
    return out


def leak_judge(before, scan1, scan2, targets, scope=(), run=None):
    if run is not None and (run.get("run") != "ok"
                            or (run.get("drove_path") is False
                                and run.get("s3_gate") != "pass")):
        return {"kind": "leak", "verdict": "unjudged",
                "s3_gate": run.get("s3_gate"),
                "why": (f"the run is {run.get('run')} and drove the path="
                        f"{run.get('drove_path')} - the leak cannot be told "
                        f"(first step that disagreed {run.get('first_mismatch')})"),
                "reports": [], "kept": [], "background": [],
                "counts": {"scan1": None, "scan2": None, "baseline": None,
                           "reported": 0, "kept": 0, "background": 0}}
    baseline = {row["key"] for row in parse_kmemleak(before)}
    first = {row["key"]: row for row in parse_kmemleak(scan1)}
    final = {row["key"]: row for row in parse_kmemleak(scan2)}
    target_set, scope_set = set(targets or ()), set(scope or ())
    reports, kept, background = [], [], []
    for key, obj in {**first, **final}.items():
        row = {"key": key, "size": obj["size"], "frames": obj["frames"][:12],
               "in_both": key in first and key in final, "baseline": key in baseline}
        hit = [frame for frame in obj["frames"] if frame in target_set]
        row["target_hit"] = hit
        row["scope_hit"] = [frame for frame in obj["frames"] if frame in scope_set][:6]
        if key in baseline:
            row["why"] = "this backtrace was in the baseline too - it is background"
            background.append(row)
        elif key not in final:
            row["why"] = "it is not in the final scan - it is only recorded"
            kept.append(row)
        elif hit:
            row["why"] = f"the final scan stack goes through target function {hit}"
            reports.append(row)
        else:
            row["why"] = "the final scan stack has no target function - it is only recorded"
            kept.append(row)
    verdict = "violated" if reports else ("satisfied" if not kept else "unjudged")
    return {"kind": "leak", "verdict": verdict,
            "s3_gate": None if run is None else run.get("s3_gate"),
            "why": (f"{len(reports)} leaked objects go through the target function"
                    if reports else
                    (f"{len(kept)} objects left but not the target - it is not told"
                     if kept else "no object is left")),
            "reports": reports, "kept": kept, "background": background,
            "counts": {"scan1": len(first), "scan2": len(final),
                       "baseline": len(baseline), "reported": len(reports),
                       "kept": len(kept), "background": len(background)}}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--has", metavar="HARNESS")
    parser.add_argument("--judge", nargs=4,
                        metavar=("HARNESS", "BEFORE", "SCAN1", "SCAN2"))
    parser.add_argument("--run", metavar="RUN_JSON")
    args = parser.parse_args(argv[1:])

    def load(path):
        return json.loads(pathlib.Path(path).read_text(errors="replace"))

    def text(path):
        return pathlib.Path(path).read_text(errors="replace")

    if args.has:
        return 0 if specs_of(load(args.has)) else 1
    if args.judge:
        harness = load(args.judge[0])
        targets = [row.get("fn") for row in harness.get("reach_targets") or []
                   if row.get("fn")]
        trigger = ((harness.get("trigger_point") or {}).get("function")
                   or (harness.get("target") or {}).get("function"))
        if trigger and trigger not in targets:
            targets.append(trigger)
        surface = PREP / "surface.jsonl"
        scope = ([json.loads(line)["fn"] for line in surface.read_text().splitlines()
                  if line.strip()] if surface.is_file() else [])
        run = load(args.run) if args.run and pathlib.Path(args.run).is_file() else None
        out = leak_judge(text(args.judge[1]), text(args.judge[2]),
                         text(args.judge[3]), targets, scope, run)
        print(json.dumps(out, ensure_ascii=False))
        return {"violated": 0, "satisfied": 1}.get(out["verdict"], 3)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
