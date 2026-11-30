#!/usr/bin/env python3
import argparse
import hashlib
import json
import pathlib
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
S1 = HERE.parent
PREP = S1.parent / "0_Pipeline_Preparation"


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old-source", required=True)
    ap.add_argument("--new-source", required=True)
    ap.add_argument("--out", default=str(S1 / "changed_functions_7.4-rc4.json"))
    args = ap.parse_args()
    old_root = pathlib.Path(args.old_source)
    new_root = pathlib.Path(args.new_source)
    old_map = subprocess.check_output(
        ["git", "show", "6289323:0_Pipeline_Preparation/surface.jsonl"],
        cwd=PREP.parent, text=True).splitlines()
    old_ranges = {(r["file"], r["fn"]): r.get("line")
                  for r in map(json.loads, old_map) if r.get("line")}
    new_ranges = {(r["file"], r["fn"]): r.get("line")
                  for r in map(json.loads, (PREP / "surface.jsonl").read_text().splitlines())
                  if r.get("line")}
    rows = []
    for (rel, fn), new_line in sorted(new_ranges.items()):
        new_lines = (new_root / rel).read_text(errors="replace").splitlines()
        new_body = "\n".join(new_lines[new_line[0] - 1:new_line[1]])
        old_line = old_ranges.get((rel, fn))
        old_body = None
        if old_line and (old_root / rel).is_file():
            old_lines = (old_root / rel).read_text(errors="replace").splitlines()
            old_body = "\n".join(old_lines[old_line[0] - 1:old_line[1]])
        if old_body == new_body:
            continue
        rows.append({
            "file": rel,
            "fn": fn,
            "change": "new" if old_body is None else "changed",
            "old_line": old_line,
            "new_line": new_line,
            "old_sha256": digest(old_body) if old_body is not None else None,
            "new_sha256": digest(new_body),
            "line": new_line
        })
    out = {
        "_why": "Exact S0 function text changed from Linux 7.3.1 to 7.4-rc4, or the function is new to the S0 map. Both sides use their surface.jsonl function ranges.",
        "old_map": "6289323:0_Pipeline_Preparation/surface.jsonl",
        "old_source": str(old_root),
        "new_source": str(new_root),
        "functions": rows,
    }
    pathlib.Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n")
    print(f"{len(rows)} changed/new functions -> {args.out}")
    print(f"sunrpc {sum(r['file'].startswith('net/sunrpc/') for r in rows)}")


if __name__ == "__main__":
    main()
