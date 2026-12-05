#!/usr/bin/env python3
import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PREP = pathlib.Path(os.environ.get("PREP", ROOT / "0_Pipeline_Preparation"))
GB = pathlib.Path(os.environ.get("GCOV_BUILD", PREP / "work/build/gcov"))

FUNC = re.compile(r"^function\s+(\S+)\s+called\s+(\d+)\s+returned\s+\d+%?"
                  r"\s+blocks executed\s+(\d+)%")

LINE = re.compile(r"^\s*([#=*\d-]+)\s*:\s*(\d+)\s*:(.*)$")
BR = re.compile(r"^branch\s+(\d+)\s+(?:taken\s+(\d+)|never executed)")


def lines_of(text):
    out, cur = {}, None
    for ln in text.splitlines():
        m = LINE.match(ln)
        if m:
            raw, n = m.group(1).strip(), int(m.group(2))
            if n == 0:
                cur = None
                continue
            cnt = (None if raw == "-" else
                   0 if raw.startswith("#") or raw.startswith("=") else
                   int(raw.rstrip("*")) if raw.rstrip("*").isdigit() else None)
            cur = out.setdefault(n, {"count": cnt, "branches_pct": []})
            continue
        m = BR.match(ln.strip())
        if m and cur is not None:
            cur["branches_pct"].append(int(m.group(2)) if m.group(2) else None)
    return out


def llvm_cov():
    for c in ("llvm-cov-18", "llvm-cov"):
        p = shutil.which(c)
        if p:
            return p
    sys.exit("llvm-cov is missing - this is a clang build, so GNU gcov cannot be used (the magic is oncg)")


LINES = {}


def decode(tgz, files):
    cov = llvm_cov()
    LINES.clear()
    unins = [f for f in files if not (GB / (f[:-2] + ".gcno")).exists()]
    files = [f for f in files if f not in unins]
    out, placed = {f: None for f in unins}, []
    with tempfile.TemporaryDirectory(prefix="gcov-") as td:
        ex = pathlib.Path(td) / "tar"
        work = pathlib.Path(td) / "work"
        ex.mkdir()
        with tarfile.open(tgz) as t:
            t.extractall(ex, filter="data")
        found = {}
        for g in ex.rglob("*.gcda"):
            s = str(g)
            for f in files:
                if s.endswith(f[:-2] + ".gcda"):
                    found[f] = g
                    break
        for f in files:
            if f not in found:
                out[f] = None
                continue
            d = work / pathlib.Path(f).parent
            d.mkdir(parents=True, exist_ok=True)
            stem = pathlib.Path(f).stem
            (d / f"{stem}.gcno").symlink_to(GB / (f[:-2] + ".gcno"))
            shutil.copy(found[f], d / f"{stem}.gcda")
            placed.append(f[:-2] + ".gcda")
            subprocess.run([cov, "gcov", "-b", "-f", f"{stem}.gcno"],
                           cwd=d, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            gf = d / f"{pathlib.Path(f).name}.gcov"
            if not gf.exists():
                out[f] = None
                continue
            body = gf.read_text(errors="replace")
            fns = {}
            for line in body.splitlines():
                m = FUNC.match(line)
                if m:
                    fns[m.group(1)] = {"calls": int(m.group(2)),
                                       "blocks_pct": int(m.group(3))}
            out[f] = fns
            LINES[f] = lines_of(body)
    return out, placed, unins


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("tgz")
    ap.add_argument("out")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--line", action="append", default=[])
    a = ap.parse_args(argv[1:])
    files = sorted(set(a.files) | {x.rsplit(":", 1)[0] for x in a.line})
    res, placed, unins = decode(a.tgz, files)
    want = {}
    for x in a.line:
        f, _, n = x.rpartition(":")
        if f and n.isdigit():
            want.setdefault(f, []).append(int(n))
    asked = {}
    for f, ns in want.items():
        L = LINES.get(f) or {}
        for n in ns:
            prev = None
            for k in range(n - 1, max(0, n - 61), -1):
                if (L.get(k) or {}).get("branches_pct"):
                    prev = {"line": k, "count": L[k]["count"],
                            "branches_pct": L[k]["branches_pct"]}
                    break
            asked[f"{f}:{n}"] = {
                "count": (L.get(n) or {}).get("count"),
                "branches_pct": (L.get(n) or {}).get("branches_pct") or [],
                "measured": n in L,
                "branch_before": prev}
    rec = {"tgz": a.tgz, "gcov_build": str(GB), "placed": placed,
           "lines": asked,
           "line_counts": {f: {str(n): row.get("count") for n, row in ls.items()}
                           for f, ls in LINES.items()},
           "_lines_why": "the line the candidate pointed at and **the branch in front of it**. count=null is "
                         "a line that is not code (a declaration, a brace) and is not 'not reached'. "
                         "measured=false means that line is not in that file's .gcov "
                         "(no instrumentation, or the line numbers differ from the source)",
           "uninstrumented": unins,
           "_uninstrumented_why": "there is no .gcno in the gcov build tree - it is a header, or that "
                                  "file is not instrumented. The functions of that file are "
                                  "'cannot be measured', not 'not reached'",
           "files": res}
    pathlib.Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.out).write_text(json.dumps(rec, ensure_ascii=False, indent=1) + "\n")
    tot = sum(len(v) for v in res.values() if v)
    hit = sum(1 for v in res.values() if v for x in v.values() if x["calls"] > 0)
    print(f"→ {a.out}")
    print(f"  {len(files)} files · {len(placed)} .gcda placed · "
          f"{tot} functions · {hit} called")
    for f, v in res.items():
        if v is None:
            print(f"    {f}: " + ("no instrumentation (.gcno) - cannot be measured" if f in unins
                                  else "no .gcda"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
