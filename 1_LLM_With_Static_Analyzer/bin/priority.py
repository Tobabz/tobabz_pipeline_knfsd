#!/usr/bin/env python3
import argparse
import collections
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
S1 = HERE.parent

import pool

AXES = ("attacker_control", "evidence", "impact")
CHANGED = S1 / "changed_functions_7.4-rc4.json"


def _overlaps(rng, row):
    return (rng.get("file") == row.get("file")
            and row.get("line")
            and not (row["line"][1] < rng["line"][0]
                     or row["line"][0] > rng["line"][1]))


def _tie_key(bundle):
    anchor = bundle.get("anchor") or {}
    return [
        bundle.get("src_file") or "",
        anchor.get("file") or "",
        anchor.get("line") if isinstance(anchor.get("line"), int) else 0,
        bundle.get("hypothesis") or "",
        bundle.get("bundle_id") or "",
    ]


def changed_rows(path=CHANGED):
    data = json.loads(pathlib.Path(path).read_text())
    return data.get("functions") or []


def rank_bundles(bundles, surface_rows, changed):
    ranked = []
    for bundle in bundles:
        ranges = bundle.get("ranges") or []
        cited = [r for r in surface_rows if any(_overlaps(q, r) for q in ranges)]
        changed_hit = [r for r in changed if any(_overlaps(q, r) for q in ranges)]
        llm = {
            axis: int(((bundle.get("priority") or {}).get(axis) or {}).get("score", 0))
            for axis in AXES
        }
        scores = dict(llm)
        scores["s0_location"] = max((pool.s0_location_score(r) for r in cited),
                                    default=0)
        scores["changed_7_4"] = int(bool(changed_hit))
        classes = bundle.get("suspect_class") or ["(none)"]
        ranked.append({
            "bundle_id": bundle["bundle_id"],
            "suspect_class": classes[0],
            "scores": scores,
            "total": sum(scores.values()),
            "e3_confirmed": any(r.get("e3") == "confirmed" for r in cited),
            "changed_functions": sorted({f"{r['file']}:{r['fn']}" for r in changed_hit}),
            "tie_key": _tie_key(bundle),
        })

    groups = collections.defaultdict(list)
    for row in ranked:
        groups[row["suspect_class"]].append(row)

    def key(row):
        return (-row["total"], -int(row["e3_confirmed"]), row["tie_key"])

    for rows in groups.values():
        rows.sort(key=key)
    classes = sorted(groups, key=lambda cls: (key(groups[cls][0]), cls))
    out = []
    while any(groups.values()):
        for cls in classes:
            if groups[cls]:
                out.append(groups[cls].pop(0))
    for position, row in enumerate(out, 1):
        row["position"] = position
    return out


def write_rank(path, bundles, surface_rows, changed_path=CHANGED):
    rows = rank_bundles(bundles, surface_rows, changed_rows(changed_path))
    pathlib.Path(path).write_text("".join(
        json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("order",))
    ap.add_argument("path")
    args = ap.parse_args()
    for line in pathlib.Path(args.path).read_text().splitlines():
        if line.strip():
            print(json.loads(line)["bundle_id"])


if __name__ == "__main__":
    main()
