#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"
exec "$WORK/venv/bin/python" -I - "$PREP" <<'PY'
import json, sys, pathlib, collections

PREP = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(PREP / "bin"))
import scopelib

G = PREP / "evidence" / "gcov"

import json as _json
_scope = _json.loads((PREP / "scope.json").read_text())
NFSD_SPLIT = [("nfsd: nfs4", ("nfs4",)), ("nfsd: nfs3acl", ("nfs3acl", "nfsacl")),
              ("nfsd: nfs3", ("nfs3",)), ("nfsd: the rest", ())]
AREAS = []
for d in _scope["dirs"]:
    dd = d.rstrip("/")
    if dd == "fs/nfsd":
        AREAS += [(n, dd, pats) for n, pats in NFSD_SPLIT]
    else:
        AREAS.append((dd, dd, ()))
for f in _scope["files"]:
    _d = str(pathlib.PurePosixPath(f).parent)
    _b = pathlib.PurePosixPath(f).name
    AREAS.append((f, _d, (_b,)))
    AREAS.append((f"{_d}/ the rest (collected incidentally, outside scope)", _d, ()))
_scope_area_count = len(AREAS)
_cdj = G / "_dirs.json"
if _cdj.is_file():
    _known = {a[1] for a in AREAS}
    for _d2 in sorted(_json.loads(_cdj.read_text())["dirs"]):
        _dd2 = _d2.rstrip("/")
        if _dd2 and _dd2 not in _known:
            AREAS.append(("collected incidentally (outside scope)", _dd2, ()))
            _known.add(_dd2)

def area_of(d, src):
    path = f"{d}/{src}" if d else src
    if scopelib.ok(PREP, path):
        for name, dirpat, pats in AREAS[:_scope_area_count]:
            if d == dirpat and (not pats or src.startswith(pats)):
                return name
        for name, dirpat, pats in AREAS[:_scope_area_count]:
            if d.startswith(dirpat.rstrip("/") + "/") and not pats:
                return name
    for name, dirpat, pats in AREAS:
        if d == dirpat and (not pats or src.startswith(pats)):
            return name
    return None

allf = collections.defaultdict(set)
exef = collections.defaultdict(set)
tot_a, tot_e = set(), set()
oos_inline, oos_inline_e = set(), set()
allp = sorted(G.glob("*.funcs.jsonl"))
basep = [p for p in allp if "baseline" in p.stem]
sets = [p for p in allp if p not in basep]
_labels = sorted({p.stem.split(".r")[0] for p in sets})

base = {}
for p in sorted(basep):
    for line in open(p):
        r = json.loads(line)
        if "fn" not in r or r["fn"].startswith("_Z") or not r.get("src"):
            continue
        k = (r["fn"], r["src"])
        base[k] = max(base.get(k, 0), r.get("calls", 0))

for p in sets:
    for line in open(p):
        r = json.loads(line)
        if "fn" not in r or not r.get("src"):
            continue
        k = (r["fn"], r["src"])
        d, src = r["src"].rsplit("/", 1) if "/" in r["src"] else ("", r["src"])
        if r["fn"].startswith("_Z"):
            continue
        hit = r.get("calls", 0) > base.get(k, 0)
        a = area_of(d, src)
        if a:
            tot_a.add(k)
            if hit:
                tot_e.add(k)
            allf[a].add(k)
            if hit:
                exef[a].add(k)
        else:
            oos_inline.add(k)
            if hit:
                oos_inline_e.add(k)

print(f"{len(_labels)} probe and QA sets ({len(sets)} measurements, repeats included), "
      f"minus {len(basep)} idle baselines taken **as a max**. Areas are source directories.\n"
      f"This table is an **upper bound of the union** - G0 is decided with the **intersection** "
      f"of repeats plus a calls-per-second normalisation (surface.jsonl), so it is smaller.\n")
print(f"| area | ran / total | share |")
print(f"|---|---|---|")
seen = set()
for name, _, _p in AREAS:
    if name in seen:
        continue
    seen.add(name)
    a, e = len(allf[name]), len(exef[name])
    if a:
        print(f"| {name} | {e:,} / {a:,} | {100*e/a:.1f}% |")
    else:
        print(f"| {name} | 0 / 0 | - (no gcov record: module not loaded, and so on) |")
_byname = {n for n, _, _ in AREAS}
_oos = next((n for n in sorted(_byname)
             if "collected incidentally" in n), None)
_oa, _oe = (len(allf[_oos]), len(exef[_oos])) if _oos else (0, 0)
_ia, _ie = len(tot_a) - _oa, len(tot_e) - _oe
print(f"| **total (in scope)** | **{_ie:,} / {_ia:,}** | **{100*_ie/_ia:.1f}%** |")
if _oa:
    print(f"| total (+ collected incidentally, outside scope) | {len(tot_e):,} / {len(tot_a):,} | {100*len(tot_e)/len(tot_a):.1f}% |")
if oos_inline:
    print(f"| headers inlined from outside scope (include/ and such, not in the denominator) | {len(oos_inline_e):,} / "
          f"{len(oos_inline):,} | {100*len(oos_inline_e)/len(oos_inline):.1f}% |")

surf = PREP / "surface.jsonl"
if surf.is_file():
    g0 = [json.loads(l) for l in open(surf)]
    g0 = [r for r in g0 if r.get("gate") == "G0"]
    def grp(r):
        f = r.get("file") or ""
        for d in ("fs/nfsd", "fs/lockd", "net/sunrpc/auth_gss", "net/sunrpc",
                  "net/handshake", "net/core", "net/ipv4", "net/ipv6", "net/tls"):
            if f.startswith(d):
                return d
        return f.rsplit("/", 1)[0] if "/" in f else (f or "(unknown)")
    print(f"\n\npre-auth surface (gate=G0) - {len(g0)} functions in total\n")
    print("| directory | functions | note |")
    print("|---|---|---|")
    cnt = collections.Counter(grp(r) for r in g0)
    byp = collections.Counter(grp(r) for r in g0 if r.get("bypass"))
    for d, n in cnt.most_common():
        note = f"of those, G1 bypass {byp[d]}" if byp[d] else ""
        print(f"| {d} | {n} | {note} |")
    print(f"\nG1 bypass detail: " + ", ".join(
        f"{k} {v}" for k, v in collections.Counter(
            r["bypass"] for r in g0 if r.get("bypass")).most_common()))
PY
