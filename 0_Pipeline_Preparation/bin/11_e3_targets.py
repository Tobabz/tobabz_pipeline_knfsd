#!/usr/bin/env python3
"""List the in-scope E3 functions that no current remote-request set executes.

The execution rule intentionally matches bin/07_coverage.sh: an observed set
must have more raw calls than the maximum of all idle baselines.  Only surface
rows with a two-value ``cov`` record are candidates; an absent record means the
function was not measured and cannot honestly be called an unexecuted target.

Outputs (under evidence/ by default):
  e3_targets.jsonl       one row per target
  e3_target_roots.md     greedy entry-root coverage table and totals
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import re
from typing import Iterable


def _rows(path: pathlib.Path) -> Iterable[dict]:
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def _key(row: dict) -> tuple[str | None, str | None]:
    return row.get("fn"), row.get("src") or row.get("file")


def measured_sets(gcov: pathlib.Path) -> tuple[dict, set, list[str]]:
    files = sorted(gcov.glob("*.funcs.jsonl"))
    baselines = [p for p in files if "baseline" in p.stem]
    sets = [p for p in files if p not in baselines]
    base: dict[tuple[str, str], int] = {}
    for path in baselines:
        for row in _rows(path):
            key = _key(row)
            if all(key) and not str(key[0]).startswith("_Z"):
                base[key] = max(base.get(key, 0), row.get("calls", 0))
    hit: set[tuple[str, str]] = set()
    for path in sets:
        for row in _rows(path):
            key = _key(row)
            if (all(key) and not str(key[0]).startswith("_Z")
                    and row.get("calls", 0) > base.get(key, 0)):
                hit.add(key)
    labels = sorted({p.stem.split(".r")[0] for p in sets})
    return base, hit, labels


def needs_configuration(row: dict) -> tuple[bool, list[str]]:
    f = row.get("file") or ""
    why = []
    if "/auth_gss/" in f:
        why.append("KDC/RPCSEC_GSS is not configured")
    if any(x in f for x in ("layout", "blocklayout", "flexfile")):
        why.append("pNFS layout export is not configured")
    if "/xprtrdma/" in f:
        why.append("RDMA transport is not configured")
    roots = row.get("roots") or []
    special = ("LAYOUT", "GETDEVICE", "COPY_NOTIFY", "GSS")
    if roots and all(any(word in root.upper() for word in special) for root in roots):
        if not why:
            why.append("all static entry roots require pNFS or RPCSEC_GSS")
    return bool(why), why


_VERSION = re.compile(r"^[0-9]+(?:,[0-9]+)*$")


def root_family(root: str) -> str:
    parts = root.split(":")
    if len(parts) >= 3 and _VERSION.fullmatch(parts[1]):
        return ":".join((parts[0], *parts[2:]))
    return root


def greedy_roots(rows: list[dict]) -> tuple[list[dict], int]:
    remaining = {(r["fn"], r["file"]): r for r in rows}
    first_seen: dict[str, int] = {}
    for row in rows:
        for raw in row.get("roots") or []:
            root = root_family(raw)
            first_seen.setdefault(root, len(first_seen))
    out = []
    while remaining:
        counts = collections.Counter()
        for row in remaining.values():
            counts.update(set(root_family(x) for x in row.get("roots") or []))
        if not counts:
            break
        root, count = min(counts.items(),
                          key=lambda item: (-item[1], first_seen[item[0]], item[0]))
        out.append({"root": root, "new_functions": count,
                    "remaining_after": len(remaining) - count})
        remaining = {
            key: row for key, row in remaining.items()
            if root not in {root_family(x) for x in row.get("roots") or []}
        }
    return out, len(remaining)


def build(prep: pathlib.Path) -> tuple[list[dict], dict]:
    surface_path = prep / "surface.jsonl"
    async_path = prep / "async_entry.json"
    gcov = prep / "evidence" / "gcov"
    surface = list(_rows(surface_path))
    async_functions = set(json.loads(async_path.read_text(encoding="utf-8"))
                          .get("functions") or {})
    baseline, hit, labels = measured_sets(gcov)
    targets = []
    skipped_unmeasured = 0
    for row in surface:
        key = row.get("fn"), row.get("file")
        if row.get("reach") == "not-built" or row.get("fn") in async_functions:
            continue
        if len(row.get("cov") or []) != 2:
            skipped_unmeasured += 1
            continue
        if baseline.get(key, 0) > 0 or key in hit:
            continue
        configured, why = needs_configuration(row)
        targets.append({
            "fn": row["fn"], "file": row["file"], "line": row.get("line"),
            "reach": row.get("reach"), "roots": row.get("roots") or [],
            "configuration_required": configured,
            "configuration_reason": why,
        })
    targets.sort(key=lambda r: (r["configuration_required"], r["file"],
                                (r.get("line") or [0])[0], r["fn"]))
    runnable = [r for r in targets if not r["configuration_required"]]
    greedy, uncovered = greedy_roots(runnable)
    meta = {
        "surface": len(surface), "targets": len(targets),
        "configuration_required": len(targets) - len(runnable),
        "runnable": len(runnable),
        "runnable_by_reach": dict(sorted(collections.Counter(
            r["reach"] for r in runnable).items())),
        "unmeasured_surface_rows_skipped": skipped_unmeasured,
        "measurement_labels": labels, "greedy_roots": greedy,
        "without_roots": uncovered,
        "surface_sha256": hashlib.sha256(surface_path.read_bytes()).hexdigest(),
    }
    return targets, meta


def write(prep: pathlib.Path, out_jsonl: pathlib.Path,
          out_md: pathlib.Path) -> dict:
    targets, meta = build(prep)
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with out_jsonl.open("w", encoding="utf-8") as f:
        for row in targets:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    lines = [
        "# Unexecuted E3 remote-request targets", "",
        (f"{meta['targets']:,} measured in-scope functions are not executed by any "
         f"current set; {meta['configuration_required']:,} need a lab facility and "
         f"{meta['runnable']:,} are runnable in the default profile."), "",
        "Runnable reach classes: " + ", ".join(
            f"{k} {v:,}" for k, v in meta["runnable_by_reach"].items()), "",
        "| greedy order | entry root | newly covered functions | remaining |",
        "|---:|---|---:|---:|",
    ]
    for i, row in enumerate(meta["greedy_roots"], 1):
        lines.append(f"| {i} | `{row['root']}` | {row['new_functions']:,} | "
                     f"{row['remaining_after']:,} |")
    if meta["without_roots"]:
        lines += ["", f"Functions without a usable root: {meta['without_roots']:,}."]
    lines += ["", "```json", json.dumps(meta, ensure_ascii=False, indent=1,
                                               sort_keys=True), "```", ""]
    out_md.write_text("\n".join(lines), encoding="utf-8")
    return meta


def main() -> None:
    here = pathlib.Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--prep", type=pathlib.Path, default=here)
    ap.add_argument("--jsonl", type=pathlib.Path)
    ap.add_argument("--markdown", type=pathlib.Path)
    args = ap.parse_args()
    evidence = args.prep / "evidence"
    meta = write(args.prep, args.jsonl or evidence / "e3_targets.jsonl",
                 args.markdown or evidence / "e3_target_roots.md")
    print(json.dumps(meta, ensure_ascii=False, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
