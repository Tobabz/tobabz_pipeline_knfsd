#!/usr/bin/env bash
set -euo pipefail
PREP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PREP"
OUTF=""
if [ "${1:-}" = "--out" ]; then
  OUTF="${2:?--out needs a path after it}"
fi
python3 - "$OUTF" <<'PYEOF'
import collections
import csv
import json
import os
import pathlib
import re
import sys

OUTF = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else None
PREP = pathlib.Path.cwd()
SRC = PREP / (os.environ.get("KERNEL_SRC") or "work/src/linux-7.3.1")
QL = PREP / "work/ql/out"
scope = json.loads((PREP / "scope.json").read_text())

files = []
for d in scope["dirs"]:
    base = SRC / d
    if base.is_dir():
        for ext in ("*.c", "*.h"):
            files += [str(p.relative_to(SRC)) for p in sorted(base.rglob(ext))]
for f in scope.get("files") or []:
    if (SRC / f).exists():
        files.append(f)
files = sorted(set(files))

OPS = ("rpc_release", "rpc_call_done", "rpc_call_prepare")
RX = re.compile(r"\.\s*(" + "|".join(OPS) + r")\s*=\s*&?(\w+)")

text = {}
for rel in files:
    p = SRC / rel
    try:
        text[rel] = p.read_text(errors="replace")
    except OSError:
        pass

reg = collections.defaultdict(lambda: {"file": None, "as": set()})
for rel, t in text.items():
    for m in RX.finditer(t):
        e = reg[m.group(2)]
        e["as"].add(m.group(1))
        if e["file"] is None:
            e["file"] = rel

direct = collections.Counter()
defined = {}
how = None
qd = QL / "q_direct.csv"
qf = QL / "q_fns.csv"
if qf.is_file():
    with open(qf, newline="") as fh:
        for r in csv.DictReader(fh):
            n = r.get("name")
            if n in reg and n not in defined and r.get("s"):
                defined[n] = r.get("file") or ""
if qd.is_file():
    how = "codeql:q_direct.csv"
    exact = {f"{n}@{f}": n for n, f in defined.items() if f}
    byname = {n for n in reg if n not in defined}
    with open(qd, newline="") as fh:
        for r in csv.DictReader(fh):
            ek = r.get("ek") or ""
            if ek in exact:
                direct[exact[ek]] += 1
            else:
                n = ek.split("@", 1)[0]
                if n in byname:
                    direct[n] += 1
if how is None:
    sys.exit("work/ql/out/q_direct.csv is missing - the direct-call decision is not "
             "fallen back to a regex. Run ql/run_extract.sh first")

surf = PREP / "surface.jsonl.new"
if not surf.is_file():
    surf = PREP / "surface.jsonl"
observed = {}
if surf.is_file():
    for line in open(surf):
        r = json.loads(line)
        if r.get("fn") in reg and r.get("e3") == "confirmed":
            observed.setdefault(r["fn"], sorted(r.get("probe_id") or []))
else:
    sys.exit("surface.jsonl is missing - 'cannot be driven' is not decided without E3 measurement")

pure, dropped_obs = {}, {}
for fn in sorted(reg):
    if direct[fn]:
        continue
    if fn in observed:
        dropped_obs[fn] = {"file": defined.get(fn) or reg[fn]["file"],
                           "as": sorted(reg[fn]["as"]),
                           "probe_id": observed[fn]}
        continue
    pure[fn] = {"file": defined.get(fn) or reg[fn]["file"],
                "as": sorted(reg[fn]["as"])}

out = {
    "_why": "functions a harness **cannot drive**. When S3 cannot reach one, it records"
            "blocked (the lab lacks something) rather than regenerate (the agent's fault) - "
            "no LLM call is spent on what cannot be fixed.",
    "_premise": "Registration alone decides nothing - the E3 measurement does. "
                "rpc_call_prepare always runs before the transfer (sched.c:811-813), and "
                "rpc_call_done and rpc_release run on an error exit too (:838-855,891-894). "
                "The server-side callbacks are soft RPC (nfs4callback.c:1890-1891, "
                "fs/lockd/host.c:496-501), so they run after the timeout even with no listener. "
                ".",
    "criterion": "All three: (1) registered as .rpc_release/.rpc_call_done/"
                 ".rpc_call_prepare of an rpc_call_ops, (2) CodeQL q_direct finds no direct "
                 "call, (3) E3 never observed it run.",
    "direct_call_source": how,
    "e3_source": "surface.jsonl sha256:" + __import__("hashlib").sha256(
        surf.read_bytes()).hexdigest()[:16],
    "generator": "bin/09_async_entry.sh",
    "scope": "scope.json",
    "scanned_files": len(files),
    "callback_registered": len(reg),
    "functions": pure,
    "also_called_directly": {fn: direct[fn] for fn in sorted(reg) if direct[fn]},
    "observed_in_e3": dropped_obs,
}
body = json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True)
if OUTF:
    d = pathlib.Path(OUTF)
    t = d.with_suffix(d.suffix + ".tmp")
    t.write_text(body + "\n", encoding="utf-8")
    os.replace(t, d)
    print(f"{d}: {len(pure)} functions cannot be driven "
          f"(registered {len(reg)} - called directly {len(out['also_called_directly'])} "
          f"- observed running {len(dropped_obs)})", file=sys.stderr)
else:
    print(body)
PYEOF
