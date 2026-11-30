#!/usr/bin/env python3
import os, sys, json, pathlib, collections

P = pathlib.Path(sys.argv[1])
ARGS = sys.argv[2:]
PROMOTE = "--promote" in ARGS
WRITE_NUM = "--write-numbers" in ARGS
EV = P / "evidence"
SRC = P / (os.environ.get("KERNEL_SRC") or "work/src/linux-7.4-rc4")

CANDS = ["surface.jsonl", "out_of_scope_reach.jsonl", "surface_meta.json"]


def cand(name):
    n = P / (name + ".new")
    return n if n.is_file() else P / name

sys.path.insert(0, str((P / "bin").resolve()))
import scopelib

SCOPE = scopelib.prefixes(P)


def _ins(f):
    return scopelib.in_scope(f or "", SCOPE, P)
fail = 0
ran = 0
def ok(label, good, detail=""):
    global fail, ran
    ran += 1
    mark = "pass" if good else "fail"
    if not good:
        fail += 1
    print(f"  [{mark}] {label}{'  — ' + detail if detail else ''}")

def jl(p, required=True):
    if not p.exists():
        if required:
            sys.exit(f"no input: {p} - not passed over as 0/0 pass")
        return []
    return [json.loads(l) for l in open(p) if l.strip()]

src_cache = {}
def line_of(rel, n):
    if rel not in src_cache:
        f = SRC / rel
        src_cache[rel] = f.read_text(errors="replace").splitlines() if f.is_file() else None
    L = src_cache[rel]
    return L[n - 1] if L and 0 < n <= len(L) else None

print("\n[1] verified quotes vs the source (unverified rows counted separately)")
tot = bad = skipped = 0
badlist = []
unverified_bad = []
for name in ("entry_tables", "ops_tables", "pipeline", "boundary"):
    rows = jl(EV / f"{name}.jsonl")
    n = b = 0
    for r in rows:
        if r.get("verified") is False:
            skipped += 1
            reason = r.get("note") or r.get("why") or ""
            if not reason.startswith("UNVERIFIED on Linux 7.4-rc4:"):
                unverified_bad.append(f"{name} row {r.get('id') or r.get('fn') or "?"}")
            continue
        for fld_f, fld_l, fld_q in (("file", "line", "quote"),):
            if r.get(fld_q) is None or r.get(fld_l) is None:
                continue
            n += 1
            if line_of(r[fld_f], int(r[fld_l])) != r[fld_q]:
                b += 1; badlist.append(f"{name} {r[fld_f]}:{r[fld_l]}")
        g = r.get("guard")
        if isinstance(g, dict) and g.get("quote"):
            n += 1
            if line_of(g["file"], int(g["line"])) != g["quote"]:
                b += 1; badlist.append(f"{name}.guard {g['file']}:{g['line']}")
    tot += n; bad += b
    print(f"    {name:14} {n - b}/{n}")
ok("every unverified row has an explicit reason", not unverified_bad,
   f"{skipped} rows" + (f", bad: {unverified_bad[:3]}" if unverified_bad else ""))
ok("every verified quote matches", bad == 0, f"{tot - bad}/{tot}, unverified rows {skipped}" + (f", mismatch example: {badlist[:3]}" if badlist else ""))

_surf = cand("surface.jsonl")
print(f"\n[2] {_surf.name} consistency" + ("  (candidate, before promotion)" if _surf.suffix == ".new" else ""))
rows = jl(_surf)
need = {"fn", "file", "line", "gate", "gate_src", "phase", "stage", "bypass", "e3", "u",
        "cov", "runtime_gate", "probe_id", "reach", "tags", "roots_more",
        "postgate_in", "stage_hint", "stage_hint_from", "stage_hint_depth",
        "prog", "prog_src", "ops", "subsys", "src_gate", "cov_attempted"}
miss = [r["fn"] for r in rows if not need.issubset(r)]
ok("schema complete", not miss, f"{len(rows)} rows, missing {len(miss)}")

bad_src = [r["fn"] for r in rows
           if r["gate_src"].startswith("measured") and not r["probe_id"]]
ok("measured yet probe_id not empty", not bad_src, f"{len(bad_src)}")

PRE_LBL = ("clean-PA", "PA-U", "PA-")
bad_ph = [r["fn"] for r in rows if r["gate"] and r["phase"] !=
          {"G0": "pre", "G1": "post", "G2": "post"}[r["gate"]]]
ok("phase: pre <=> G0 (G1 is **after** mapping)", not bad_ph, f"{len(bad_ph)}")
bad_ph2 = [r["fn"] for r in rows
           if r.get("phase") == "pre" and r["gate_src"].startswith("measured:")
           and not all(l.startswith(PRE_LBL) for l in
                       r["gate_src"].split(":", 1)[1].split(","))]
ok("every measurement label of phase=pre is a pre-auth set", not bad_ph2,
   f"{len(bad_ph2)}" + (f" example: {bad_ph2[:3]}" if bad_ph2 else ""))

import ast as _ast
_SURF_AST = _ast.parse((P / "bin" / "surface.py").read_text(encoding="utf-8"))


def surf_const(name, default=None):
    for _n in _SURF_AST.body:
        if isinstance(_n, _ast.Assign) and getattr(_n.targets[0], "id", "") == name:
            try:
                return _ast.literal_eval(_n.value)
            except (ValueError, SyntaxError):
                return default
    return default


_ENUM_DECL = surf_const("BYPASS_ENUM")
ok("surface.py declares the bypass enum as a literal", bool(_ENUM_DECL),
   f"{len(_ENUM_DECL or ())} kinds" if _ENUM_DECL else "could not read BYPASS_ENUM")
ENUM = set(_ENUM_DECL or ()) | {None}
bad_bp = {r["bypass"] for r in rows} - ENUM
ok("bypass ∈ enum", not bad_bp, str(bad_bp) if bad_bp else "")

_LADDER = surf_const("SET_LADDER") or []
_rung = {val: i for i, (_ns, val, _why) in enumerate(_LADDER)}
_weaker = {val: {n for ns, _v, _w in _LADDER[:i] for n in ns}
           for i, (_ns, val, _why) in enumerate(_LADDER)}
bad_rung = []
for r in rows:
    bp = r.get("bypass")
    if bp not in _rung:
        continue
    seen = set(r.get("probe_id") or [])
    if seen & _weaker[bp]:
        bad_rung.append((r["fn"], bp, sorted(seen & _weaker[bp])))
ok("the bypass label is the **weakest** set that reached it", not bad_rung,
   f"{len(bad_rung)} were observed in a weaker set too"
   + (f" example: {bad_rung[:3]}" if bad_rung else ""))
_nullp = [r["fn"] for r in rows if r.get("bypass") == "null_proc"]
ok("null_proc holds only functions no transport, header or auth-flavour set reaches",
   all(not ({"PA-T", "PA-6T"} & set(r.get("probe_id") or [])) for r in rows
       if r.get("bypass") == "null_proc"),
   f"null_proc {len(_nullp)} rows")

_V6 = surf_const("V6_SETS") or set()
_v6rows = [r for r in rows if "ipv6-ok" in (r.get("tags") or [])]
ok("the IPv6 sets reached the map (ipv6-ok tag)", bool(_v6rows),
   f"{len(_v6rows)} rows" if _v6rows else
   "0 rows - either the IPv6 sets were not measured or their label never reached the map")
_v6bad = [r["fn"] for r in rows
          if ("ipv6-ok" in (r.get("tags") or []))
          != bool(_V6 & set(r.get("probe_id") or []))]
ok("ipv6-ok tag = observed in a v6 set", not _v6bad,
   f"{len(_v6bad)} mismatched" + (f" example: {_v6bad[:3]}" if _v6bad else ""))
_v6ok = [r for r in rows if "ipv6-ok" in (r.get("tags") or [])]
_v6by = {}
for _r in _v6ok:
    _k = "/".join((_r.get("file") or "").split("/")[:2])
    _v6by[_k] = _v6by.get(_k, 0) + 1
print(f"    ipv6-ok (in scope) {len(_v6ok)} rows - {dict(sorted(_v6by.items()))}")

_NEG = [
    ("PA-6", "tcp_v4_rcv",
     "a set sent over IPv6 only cannot drive the IPv4 receive path"),
    ("PA-6", "ip_rcv",
     "a set sent over IPv6 only cannot drive the IPv4 receive path"),
    ("PA-UDP", "svc_tcp_recvfrom",
     "a set sent over UDP only cannot drive the TCP receive path"),
    ("PA-6UDP", "svc_tcp_recvfrom",
     "a set sent over UDP only cannot drive the TCP receive path"),
]
_neg_bad = []
for _pfx, _fn, _why in _NEG:
    for r in rows:
        if r.get("fn") != _fn:
            continue
        hit = [p for p in (r.get("probe_id") or []) if p.startswith(_pfx)]
        if hit:
            _neg_bad.append(f"{_fn} ← {hit} ({_why})")
ok("negative control: no set that cannot reach it by protocol was attributed", not _neg_bad,
   f"{len(_neg_bad)}" + (f" example: {_neg_bad[:3]}" if _neg_bad else "")
   + ("" if _neg_bad else " - no IPv6-only or UDP-only set was attributed to an "
                          "IPv4 or TCP receive function"))

try:
    _sm0 = json.loads(cand("surface_meta.json").read_text(encoding="utf-8"))
except Exception:
    _sm0 = {}
_bf = (_sm0 or {}).get("base_fit") or {}
_bts = _bf.get("idle_window_seconds") or []
ok("the baseline's fixed cost was separated (two or more idle window lengths)", len(_bts) >= 2,
   f"window lengths {_bts} s · {_bf.get('idle_points')} points · keys {_bf.get('keys')}"
   if _bts else "no base_fit record - did surface.py fall back to per-second normalisation?")
_ex = _bf.get("example_fixed_cost") or {}
_tcp = (_ex.get("tcp_v4_rcv") or {}).get("a")
ok("the per-window fixed cost of tcp_v4_rcv was measured (a > 0)", bool(_tcp and _tcp > 0),
   f"a={_tcp} b={(_ex.get('tcp_v4_rcv') or {}).get('b')}" if _tcp is not None
   else f"no record ({sorted(_ex)})")

bad_bg = [r["fn"] for r in rows if r.get("bypass") and r["gate"] != "G0"]
ok("bypass => G0", not bad_bg, f"{len(bad_bg)}")

STAGES = {"P1", "P2", "P3", "P4", "P5", "P6", "Q1", "Q2", "Q3", "Q4", "Q5", "Q6"}
bad_st = {r.get("stage") for r in rows} - STAGES - {None}
ok("stage ∈ enum", not bad_st, str(bad_st) if bad_st else "")
bad_hint = {r.get("stage_hint") for r in rows} - STAGES - {None}
ok("stage_hint ∈ enum", not bad_hint, str(bad_hint) if bad_hint else "")
bad_decl = [r["fn"] for r in rows if r.get("stage") and r.get("stage_src") != "declared"]
ok("stage only on declared rows", not bad_decl, f"{len(bad_decl)}")
bad_sts = {x for r in rows for x in (r.get("stages") or [])} - STAGES
ok("stages ⊆ enum", not bad_sts, str(bad_sts) if bad_sts else "")
ORDER = {s: i for i, s in enumerate(
    ["P1", "P2", "P3", "P4", "P5", "P6", "Q1", "Q2", "Q3", "Q4", "Q5", "Q6"])}
bad_min = [r["fn"] for r in rows if r.get("stages")
           and r.get("stage") != min(r["stages"], key=lambda x: ORDER[x])]
ok("stage = min(stages)", not bad_min, f"{len(bad_min)}")

PROG_EXC = {"nlm_fopen", "nlm_fclose"}
bad_prog = []
for r in rows:
    f, pg = r.get("file") or "", r.get("prog") or []
    if not pg or r["fn"] in PROG_EXC:
        continue
    if f.startswith("fs/nfsd/") and not any(x.startswith("nfs") for x in pg):
        bad_prog.append((r["fn"], pg))
    if f.startswith("fs/lockd/") and not any(x.startswith("nlm") for x in pg):
        bad_prog.append((r["fn"], pg))
bad_ps = [r["fn"] for r in rows if r.get("prog") and not r.get("prog_src")]
ok("prog => prog_src present", not bad_ps, f"{len(bad_ps)}")
ok("prog does not contradict the program that owns the file", not bad_prog,
   f"{len(bad_prog)}" + (f" example: {bad_prog[:3]}" if bad_prog else ""))

SHARED = ("rpc_call_ops", "rpc_task.tk_action")
vague = set()
for line in open(EV / "edges.jsonl"):
    e = json.loads(line)
    v = e.get("via") or ""
    if e.get("kind") == "table" and v.startswith(SHARED) and "[" not in v:
        vague.add(v)
ok("a shared-slot table edge is pinned down to the instance", not vague,
   str(sorted(vague)[:3]) if vague else "")

bad_rg = [r["fn"] for r in rows if r.get("runtime_gate") and r["e3"] == "confirmed"]
ok("the runtime_gate claim does not contradict the measurement", not bad_rg,
   f"{len(bad_rg)} - the gate is said to be closed yet it ran" + (f" example: {bad_rg[:3]}" if bad_rg else ""))

PRE_IDS = {l.replace("clean-", "")
           for l in (surf_const("PRE") or []) + (surf_const("PREU") or [])}
if not PRE_IDS:
    ok("read the pre-auth set list out of surface.py", False,
       "could not read PRE/PREU - the both-tag check becomes meaningless")
bad_both = []
for r in rows:
    ids = set(r.get("probe_id") or [])
    want = bool(ids & PRE_IDS) and bool(ids - PRE_IDS)
    if want != ("both" in (r.get("tags") or [])):
        bad_both.append(r["fn"])
ok("both tag = observed pre and post", not bad_both,
   f"{len(bad_both)} mismatched" + (f" example: {bad_both[:3]}" if bad_both else ""))

bad_u = [r["fn"] for r in rows if r.get("u") and r["e3"] == "confirmed"]
ok("u => only on what did not run", not bad_u, f"{len(bad_u)} are confirmed yet carry u"
   + (f" example: {bad_u[:3]}" if bad_u else ""))

seen = collections.Counter((r["fn"], r.get("file")) for r in rows)
dup = [k for k, v in seen.items() if v > 1]
ok("(fn, file) unique", not dup, f"{len(dup)}" + (f" example: {dup[:3]}" if dup else ""))

GATED = tuple(json.loads((P / "scope.json").read_text())["gated_dirs"])
g0f = [r for r in rows if r["gate"] == "G0" and not r.get("bypass")
       and (r.get("file") or "") != "fs/nfsd/nfsctl.c"
       and (r.get("file") or "").startswith(GATED)]
untagged = [r["fn"] for r in g0f if "g0-unattributed" not in r.get("tags", [])]
ok("a G0 row in a gated layer with no bypass shows up as a tag", not untagged,
   f"unidentified {len(g0f)}, of those {len(untagged)} missing the tag"
   + (f" example: {untagged[:3]}" if untagged else ""))

UNPRODUCIBLE = surf_const("BYPASS_UNPRODUCIBLE", {}) or {}
ZERO_MEAS = surf_const("BYPASS_ZERO_MEASURED", {}) or {}
DECLARED = ENUM - {None}
attributed = {r.get("bypass") for r in rows if r.get("bypass")}
amb = [r["fn"] for r in rows if "bypass-ambiguous" in (r.get("tags") or [])]
producible = DECLARED - set(UNPRODUCIBLE) - set(ZERO_MEAS)
zero = sorted(producible - attributed)
ok("every bypass the implementation can produce has an attributed row", not zero,
   f"zero attributed rows: {zero}" if zero else
   f"all {len(producible)} kinds attributed ({len(UNPRODUCIBLE)} cannot be produced · "
   f"{len(ZERO_MEAS)} measured zero rows, with the reason written down)")
ok("every bypass value that cannot be produced has a reason written down",
   set(UNPRODUCIBLE) <= DECLARED and all(UNPRODUCIBLE.values()),
   f"{sorted(UNPRODUCIBLE)}" if UNPRODUCIBLE else "none - the whole enum can be produced")
_zm_bad = sorted(set(ZERO_MEAS) & attributed)
ok("a bypass written as 'measured zero rows' really has zero rows", not _zm_bad,
   f"it has attributed rows yet is written as zero: {_zm_bad}" if _zm_bad else
   (f"{sorted(ZERO_MEAS)} - reason written down" if ZERO_MEAS else "none"))
ok("every 'measured zero rows' value has a reason written down",
   set(ZERO_MEAS) <= DECLARED and all(ZERO_MEAS.values()),
   f"{len(ZERO_MEAS)} kinds" if ZERO_MEAS else "none")
ok("a gss bypass that sets cannot separate shows up as a tag", bool(amb),
   f"bypass-ambiguous {len(amb)} rows" if amb else
   "the tag has 0 rows yet gss_complete/gss_denied_swallow have 0 attributed rows")

print("\n[3] the measured claims vs the raw gcov")
G = EV / "gcov"
cache = {}


def execset(lbl):
    if lbl not in cache:
        p = G / f"{lbl}.funcs.jsonl"
        acc = set()
        if p.exists():
            for x in open(p):
                j = json.loads(x)
                if "fn" in j and j.get("calls", 0) > 0 and j.get("src"):
                    acc.add((j["fn"], j["src"]))
                    acc.add((j["fn"], None))
        cache[lbl] = acc
    return cache[lbl]


unproven = []
for r in rows:
    if not r["gate_src"].startswith("measured"):
        continue
    labels = r["gate_src"].split(":", 1)[1].split(",")
    f = r.get("file")
    key = (r["fn"], f) if f else (r["fn"], None)
    if not any(key in execset(l) or key in execset("clean-" + l) for l in labels):
        unproven.append((r["fn"], f, labels))
ok("a measured row really is in the gcov (compared down to the full source path)", not unproven,
   f"{len(unproven)} with no basis" + (f" example: {unproven[:2]}" if unproven else ""))

_dj = G / "_dirs.json"
if not _dj.is_file():
    ok("evidence/gcov/_dirs.json exists (the collection record)", False,
       "missing - run bin/04_gcov.sh again")
else:
    _d = json.loads(_dj.read_text(encoding="utf-8"))
    _att = set(_d.get("dirs") or [])
    _nog = set(_d.get("no_gcno") or [])
    ok("evidence/gcov/_dirs.json exists (the collection record)", bool(_att),
       f"collected {len(_att)} directories, cannot measure {len(_nog)}")
    _rowdirs = collections.Counter()
    for r in rows:
        f = r.get("file") or ""
        if "/" in f and r.get("reach") != "not-built":
            _rowdirs[f.rsplit("/", 1)[0] + "/"] += 1
    _hole = {d: c for d, c in _rowdirs.items() if d not in _att and d not in _nog}
    ok("every directory of the map is recorded as collected or as impossible to measure",
       not _hole,
       f"{sum(_hole.values())} rows / {len(_hole)} directories are in neither: "
       f"{sorted(_hole)[:4]}" if _hole else f"all {len(_rowdirs)} directories accounted for")
    _imposs = [r["fn"] for r in rows
               if (r.get("file") or "").rsplit("/", 1)[0] + "/" in _nog
               and r.get("e3") == "confirmed"]
    ok("rows of a directory that cannot be measured are not confirmed", not _imposs,
       f"{len(_imposs)}" + (f" example: {_imposs[:3]}" if _imposs else ""))
    _ca = [r["fn"] for r in rows
           if not r.get("cov_attempted") and r["gate_src"].startswith("measured:")]
    ok("no measured claim where cov_attempted=false", not _ca,
       f"{len(_ca)}" + (f" example: {_ca[:3]}" if _ca else ""))
    _nca = sum(1 for r in rows if not r.get("cov_attempted"))
    print(f"    ({_nca} of the map's {len(rows)} rows not measured - including what the build left out)")

_man = P / "evidence" / "ql" / "MANIFEST.json"
_qlo = P / "work" / "ql" / "out"
if not _man.is_file():
    ok("the E2 extraction snapshot is there (evidence/ql/MANIFEST.json)", False,
       "missing - bash bin/10_evidence.sh snapshot")
else:
    import hashlib as _hl

    def _sha(p):
        h = _hl.sha256()
        with open(p, "rb") as fh:
            for b in iter(lambda: fh.read(1 << 20), b""):
                h.update(b)
        return h.hexdigest()

    _m = json.loads(_man.read_text(encoding="utf-8"))
    _mf = _m.get("files") or {}
    ok("the E2 extraction snapshot is there (evidence/ql/MANIFEST.json)", bool(_mf),
       f"{len(_mf)} CSVs · codeql {_m.get('codeql_version')} · {_m.get('snapshot_utc')}")
    _qbad = []
    for _n2, _rec in sorted(_mf.items()):
        _p2 = _qlo / (_n2 + ".csv")
        if not _p2.is_file():
            _qbad.append(f"{_n2}: missing")
        elif _sha(_p2) != _rec["sha256"]:
            _qbad.append(f"{_n2}: hash mismatch")
    ok("the current CSVs match the snapshot", not _qbad,
       ("; ".join(_qbad[:3]) + " — bash bin/10_evidence.sh restore") if _qbad
       else f"{len(_mf)} match")
    try:
        _meta = json.loads(cand("surface_meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        _meta = {}
    _h2 = _hl.sha256()
    for _k2 in sorted(_mf):
        _h2.update(_k2.encode()); _h2.update(_mf[_k2]["sha256"].encode())
    _want = "sha256:" + _h2.hexdigest()[:16]
    _got = ((_meta.get("ql_extract") or {}).get("digest"))
    ok("the map was built from this extraction (surface_meta.ql_extract)", _got == _want,
       f"map {_got} != snapshot {_want}" if _got != _want else _want)
    _pgc = _qlo / "q_postgate.csv"
    _pgj = EV / "postgate_sites.jsonl"
    if _pgc.is_file() and _pgj.is_file():
        import csv as _csvv
        with open(_pgc, newline="", encoding="utf-8") as _f:
            _der = {(r["caller_fn"], r["callee_fn"], int(r["site_line"]), r["gate_fn"])
                    for r in _csvv.DictReader(_f)}
        _hav = {(j["caller"], j["callee"], j["site_line"], j["gate"])
                for j in (json.loads(l) for l in open(_pgj, encoding="utf-8"))}
        _sites = {(a, b, c) for a, b, c, _g in _hav}
        ok("postgate_sites.jsonl re-derived from q_postgate.csv", _der == _hav,
           f"only in the csv {len(_der - _hav)} · only in the file {len(_hav - _der)}"
           if _der != _hav else
           f"{len(_hav)} rows = **{len(_sites)} distinct call sites** + sites under two gates "
           f"{len(_hav) - len(_sites)}")
    else:
        ok("postgate_sites.jsonl re-derived from q_postgate.csv", False,
           "q_postgate.csv or postgate_sites.jsonl is missing")

EXPECT = ["clean-baseline", "post-baseline",
          "clean-PA-T", "clean-PA-H", "clean-PA-C", "clean-PA-N", "clean-PA-M",
          "clean-PA-CB", "clean-PA-UDP", "PA-U",
          "clean-PA-6T", "clean-PA-6H", "clean-PA-6C", "clean-PA-6N", "clean-PA-6UDP",
          "QA-v4ops", "QA-raw4", "QA-v3", "QA-acl", "QA-nlm", "QA-v41", "QA-multi",
          "QA-async", "QA-pynfs",
          "QA-6"]
CONTROL = {"clean-PA-UDP": ["svc_process", "svc_udp_recvfrom"],
           "clean-PA-N": ["svc_process", "svc_tcp_recvfrom", "nfsd_dispatch"],
           "QA-v41": ["svc_process", "nfsd4_proc_compound"],
           "QA-pynfs": ["svc_process", "nfsd4_proc_compound"],
           "QA-v3": ["svc_process", "nfsd_dispatch"],
           "clean-PA-6T": ["svc_process", "tcp_v6_rcv"],
           "clean-PA-6N": ["svc_process", "nfsd_dispatch", "tcp_v6_rcv"],
           "clean-PA-6UDP": ["udpv6_rcv"],
           "QA-6": ["svc_process", "nfsd_dispatch", "tcp_v6_rcv"]}
BASELINES = {"clean-baseline", "post-baseline"}
miss_set, empty_set, noctl, dirty_base = [], [], [], []
for lbl in EXPECT:
    p = G / f"{lbl}.funcs.jsonl"
    if not p.exists():
        miss_set.append(lbl)
        continue
    es = execset(lbl)
    if not es:
        empty_set.append(lbl)
        continue
    names = {fn for fn, _ in es}
    if lbl in BASELINES:
        if "svc_process" in names:
            dirty_base.append(lbl)
    else:
        for c in CONTROL.get(lbl, ["svc_process", "svc_tcp_recvfrom"]):
            if c not in names:
                noctl.append(f"{lbl}:{c}")
ok(f"all {len(EXPECT)} expected sets are there", not miss_set, f"missing: {miss_set}")
ok("no set is empty", not empty_set, f"empty sets: {empty_set}")
ok("every set ran its positive control function", not noctl,
   f"{len(noctl)} - {noctl[:5]}" if noctl else "every per-set control besides svc_process confirmed")
ok("no RPC arrived during the idle baseline (negative control)", not dirty_base,
   f"svc_process>0 in {dirty_base} - that window was not idle" if dirty_base else "")

def _rate(lbl):
    acc, how = None, ("min" if not lbl.endswith("baseline") else "max")
    for suf in ("", ".r2", ".r3"):
        p = G / f"{lbl}{suf}.funcs.jsonl"
        m = G / f"{lbl}{suf}.meta.json"
        if not p.exists():
            continue
        sec = None
        if m.exists():
            try:
                sec = json.loads(m.read_text()).get("seconds")
            except ValueError:
                sec = None
        cur = {}
        for x in open(p):
            j = json.loads(x)
            if "fn" in j and j.get("src") and j.get("calls"):
                k = (j["fn"], j["src"])
                v = j["calls"] / sec if sec else float(j["calls"])
                cur[k] = max(cur.get(k, 0.0), v)
        if acc is None:
            acc = cur
        elif how == "min":
            acc = {k: min(v, cur.get(k, 0.0)) for k, v in acc.items()}
        else:
            for k, v in cur.items():
                acc[k] = max(acc.get(k, 0.0), v)
    return {k: v for k, v in (acc or {}).items() if v > 0}


_pau = _rate("PA-U")
_b = _rate("clean-baseline")
for _k, _v in _rate("post-baseline").items():
    _b[_k] = max(_b.get(_k, 0.0), _v)
bad_up = [r["fn"] for r in rows if "unpriv-ok" in (r.get("tags") or [])
          and _pau.get((r["fn"], r.get("file")), 0.0)
          <= _b.get((r["fn"], r.get("file")), 0.0)]
ok("the unpriv-ok tag survives the PA-U baseline subtraction", not bad_up,
   f"{len(bad_up)} with no subtraction evidence" + (f" example: {bad_up[:3]}" if bad_up else ""))

_hy = G / "_hygiene.json"
_sm = cand("surface_meta.json")
if not _sm.is_file():
    ok("the measurement hygiene record is there", False,
       f"{_sm.name} is missing - run 05_surface.sh again")
else:
    _m = json.loads(_sm.read_text())
    ok("the measurement is time-normalised (calls per second)", not _m.get("unnormalized"),
       f"{len(_m.get('unnormalized') or [])} with an unknown duration: "
       f"{(_m.get('unnormalized') or [])[:4]} - run_e3.sh writes the .meta.json"
       if _m.get("unnormalized") else "every set normalised")
    ok("every set was repeated at least twice (decided by intersection)", not _m.get("single_repeat"),
       f"only once: {(_m.get('single_repeat') or [])[:6]}" if _m.get("single_repeat")
       else f"repeated at least {min((_m.get('repeats') or {}).values() or [0])} times")
ok("the measurement conditions are recorded (timers stopped, and for how long)", _hy.is_file(),
   "evidence/gcov/_hygiene.json is missing - run_e3.sh writes it" if not _hy.is_file()
   else f"{len(json.loads(_hy.read_text()).get('timers_stopped') or [])} timers stopped")

print("\n[4] the entry tables vs the map")
entry = jl(EV / "entry_tables.jsonl")
live = {r["fn"] for r in entry
        if r.get("supported") is not False and r.get("verified") is not False}
have = {r["fn"] for r in rows} | {r["fn"] for r in jl(cand("out_of_scope_reach.jsonl"))}
missing = sorted(live - have)
ok("every non-stub entry function is in the map", not missing, f"{len(missing)} missing")
if missing:
    print(f"      example: {missing[:5]}")

print("\n[5] scope separation (both ways)")
_report = P / "work" / "ql" / "out" / "report.json"
try:
    _rx_net = json.loads(_report.read_text()).get("rx_ingress_net_fns")
except (OSError, json.JSONDecodeError):
    _rx_net = None
ok("network ingress functions remain as graph boundary nodes",
   isinstance(_rx_net, int) and _rx_net > 0,
   f"rx_ingress_net_fns={_rx_net!r}" if _rx_net is not None
   else f"missing or invalid: {_report}")

leak = [r["fn"] for r in rows if r.get("file") and not _ins(r["file"])]
ok("nothing out of scope in the map", not leak, f"{len(leak)}")

reach = jl(EV / "reach.jsonl")
in_map = {(r["fn"], r.get("file")) for r in rows}
dropped = [(r["fn"], r["file"]) for r in reach
           if _ins(r.get("file")) and (r["fn"], r["file"]) not in in_map]
ok("no in-scope reach row dropped out of the map", not dropped,
   f"{len(dropped)} missing" + (f" example: {dropped[:3]}" if dropped else ""))

bnodes = jl(cand("out_of_scope_reach.jsonl"))
misfiled = [r["fn"] for r in bnodes if _ins(r.get("file"))]
ok("no in-scope row in out_of_scope_reach", not misfiled,
   f"{len(misfiled)}" + (f" example: {misfiled[:3]}" if misfiled else ""))

print("\n[6] targets that cannot be driven vs the source")
_ae = P / "async_entry.json"
_gen = P / "bin/09_async_entry.sh"
if not _gen.is_file():
    ok("async_entry.json vs re-running its generator", False, f"no generator: {_gen}")
elif not _ae.is_file():
    ok("async_entry.json vs re-running its generator", False,
       "async_entry.json is missing - bash bin/09_async_entry.sh > async_entry.json")
else:
    import subprocess as _sp2
    _r2 = _sp2.run(["bash", str(_gen)], capture_output=True, text=True, cwd=str(P))
    _cur = _ae.read_text().rstrip("\n")
    _new = _r2.stdout.rstrip("\n")
    _ad = json.loads(_cur) if _cur.lstrip().startswith("{") else {}
    ok("async_entry.json vs re-running its generator",
       _r2.returncode == 0 and _cur == _new,
       (f"the generator exited {_r2.returncode}: {_r2.stderr[-160:]}" if _r2.returncode
        else f"out of date - it has to be written again (stored {len(_cur)}B != generated {len(_new)}B)"
        if _cur != _new
        else f"{len(_ad.get('functions') or {})} functions cannot be driven / registered "
             f"{_ad.get('callback_registered')} · scanned {_ad.get('scanned_files')} files"))

    _conf = {r["fn"] for r in rows if r.get("e3") == "confirmed"}
    _undriv = set(_ad.get("functions") or {})
    _clash = sorted(_undriv & _conf)
    ok("a function called 'cannot be driven' did not run in the measurement", not _clash,
       f"{len(_clash)} contradictions - it was observed running yet is written as 'no packet reaches it'"
       + (f" example: {_clash[:4]}" if _clash else ""))
    _obs = _ad.get("observed_in_e3") or {}
    ok("functions whose premise was disproved are written down separately", isinstance(_obs, dict),
       f"observed_in_e3 {len(_obs)} (registered only, yet measured running - soft RPC)")
    ok("the direct-call decision is CodeQL's, not a regex",
       str(_ad.get("direct_call_source") or "").startswith("codeql"),
       str(_ad.get("direct_call_source")))

print("\n[7] the recorded numbers vs the artefacts")
import re as _re
_rm = P / "evidence" / "s0_numbers.md"
_BLOCKS = ("S0-COVERAGE", "S0-NUMBERS", "S0-ARTIFACTS", "S0-GATES", "S0-KEYS")
if WRITE_NUM and not _rm.is_file():
    _rm.parent.mkdir(parents=True, exist_ok=True)
    _rm.write_text("".join(f"<!-- {b} -->\n<!-- /{b} -->\n\n"
                           for b in _BLOCKS), encoding="utf-8")
    print(f"  [record] wrote {_rm.name} ({len(_BLOCKS)} number blocks)")
if not _rm.is_file():
    ok("the S0 number record is there (evidence/s0_numbers.md)", False,
       "missing - `bin/06_verify.sh --write-numbers` writes it")
else:
    _txt = _rm.read_text()
    def _n(x):
        return f"{x:,}"
    import subprocess as _sp
    _cs = P / "bin" / "07_coverage.sh"
    if not _cs.is_file():
        ok(" coverage table vs 07_coverage.sh", False, "no such script")
    else:
        _r = _sp.run(["bash", str(_cs)], capture_output=True, text=True, cwd=str(P))
        _ls = _r.stdout.splitlines()
        try:
            _i = _ls.index("| area | ran / total | share |")
            _ends = [k for k in range(_i, len(_ls))
                     if _ls[k].startswith("| total (+")
                     or _ls[k].startswith("| **total (")]
            if not _ends:
                raise ValueError("no total row")
            _j = max(_ends)
            _tab = _ls[_i:_j + 1]
        except (ValueError, StopIteration):
            _tab = []
        CB, CBE = "<!-- S0-COVERAGE -->", "<!-- /S0-COVERAGE -->"
        if WRITE_NUM and _tab:
            _t0 = _rm.read_text()
            _i, _j = _t0.find(CB), _t0.find(CBE)
            if _i >= 0 and _j > _i:
                _rm.write_text(_t0[:_i] + CB + "\n" + "\n".join(_tab) + "\n" + _t0[_j:])
                print(f" [record] updated the coverage table in {_rm.name}")
            else:
                print(f"  [record] {_rm.name} has no coverage marker")
            _txt = _rm.read_text()
        _drift = None if WRITE_NUM else [l for l in _tab if l not in _txt]
        if _drift is None:
            print(" [record] wrote the coverage table - **it was not checked** in this run")
        else:
            ok(" coverage table vs 07_coverage.sh", bool(_tab) and not _drift,
           (f"could not find the table (the script exited {_r.returncode}): {_r.stderr[-120:]}" if not _tab else
                f"{len(_drift)} rows are not in the record: {_drift[0]}"
                f"  - write them again with `bin/06_verify.sh --write-numbers`" if _drift else
                f"{len(_tab)} rows match"))

    _st = collections.Counter(r.get("stage") for r in rows if r.get("stage"))
    _ae2 = P / "async_entry.json"
    try:
        _aed = json.loads(_ae2.read_text()) if _ae2.is_file() else {}
    except ValueError:
        _aed = {}
    _canon = [
        ("surface rows", len(rows)),
        ("boundary nodes out of scope", len(bnodes)),
        ("G0", sum(1 for r in rows if r["gate"] == "G0")),
        ("G1", sum(1 for r in rows if r["gate"] == "G1")),
        ("G2", sum(1 for r in rows if r["gate"] == "G2")),
        ("gate unknown", sum(1 for r in rows if not r["gate"])),
        ("rows with a measured basis", sum(1 for r in rows if r["gate_src"].startswith("measured"))),
        ("E3 confirmed", sum(1 for r in rows if r.get("e3") == "confirmed")),
        ("E3 background", sum(1 for r in rows if r.get("e3") == "background")),
        ("E3 unconfirmed", sum(1 for r in rows if r.get("e3") == "unconfirmed")),
        ("measured-only rows", sum(1 for r in rows if r.get("reach") == "measured-only")),
        ("rows not measured (cov_attempted=false)", sum(1 for r in rows if not r.get("cov_attempted"))),
        ("ipv6-ok rows", sum(1 for r in rows if "ipv6-ok" in (r.get("tags") or []))),
        ("ipv6-ok in sunrpc", sum(1 for r in rows
                                 if "ipv6-ok" in (r.get("tags") or [])
                                 and (r.get("file") or "").startswith("net/sunrpc/"))),
        ("ipv6-ok in nfsd and lockd", sum(1 for r in rows
                                     if "ipv6-ok" in (r.get("tags") or [])
                                     and (r.get("file") or "").startswith(
                                         ("fs/nfsd/", "fs/lockd/")))),
        ("rows attributed to a bypass", sum(1 for r in rows if r.get("bypass"))),
        ("bypass null_proc", sum(1 for r in rows if r.get("bypass") == "null_proc")),
        ("measured G0 with no identified mechanism", sum(1 for r in rows
                               if r["gate"] == "G0"
                               and r["gate_src"].startswith("measured")
                               and not r.get("bypass"))),
        ("mechanism-unidentified tag (including structural-rule G0)",
         sum(1 for r in rows if "g0-unattributed" in (r.get("tags") or []))),
        ("stage declared", sum(_st.values())),
        ("stage_hint", sum(1 for r in rows if r.get("stage_hint"))),
        ("functions that cannot be driven", len(_aed.get("functions") or {})),
    ]
    def _mk_block(name, lines, docs):
        beg, end = f"<!-- {name} -->", f"<!-- /{name} -->"
        body = "\n".join(lines)
        if WRITE_NUM:
            for d in docs:
                t = d.read_text()
                i, j = t.find(beg), t.find(end)
                if i >= 0 and j > i:
                    d.write_text(t[:i] + beg + "\n" + body + "\n" + t[j:])
                    print(f"  [record] updated {name} in {d.name}")
                else:
                    print(f"  [record] {d.name} has **no** {name} marker")
            return None
        bad = []
        if not docs:
            return bad
        for d in docs:
            t = d.read_text()
            if beg not in t:
                bad.append(f"{d.name}: no {name} marker")
                continue
            seg = t.split(beg, 1)[1].split(end, 1)[0]
            for ln in lines:
                if ln not in seg:
                    bad.append(f"{d.name}: {ln}")
        return bad

    _miss = _mk_block("S0-NUMBERS", [f"- {k}: {_n(v)}" for k, v in _canon],
                      [_rm])
    if _miss is None:
        print("  [record] wrote the number blocks - **they were not checked** in this run")
    else:
        ok("the recorded number blocks match the artefacts (every label and value)", not _miss,
       (f"{len(_miss)} differ - write them again with `bin/06_verify.sh --write-numbers`: "
        + "; ".join(_miss[:4])) if _miss
           else f"{len(_canon)} match (rows {_n(len(rows))})")

    def _lines_of(rel):
        p = P / rel
        if not p.is_file():
            return None
        with open(p, encoding="utf-8", errors="replace") as fh:
            return sum(1 for l in fh if l.strip())

    _arts = [("surface.jsonl", len(rows)), ("out_of_scope_reach.jsonl", len(bnodes))]
    for _rel in ("evidence/entry_tables.jsonl", "evidence/pipeline.jsonl",
                 "evidence/boundary.jsonl", "evidence/ops_tables.jsonl",
                 "evidence/edges.jsonl", "evidence/generic_slots.csv",
                 "evidence/reach.jsonl", "evidence/paths.jsonl",
                 "evidence/postgate_sites.jsonl", "evidence/u2_candidates.csv",
                 "evidence/unresolved.jsonl"):
        _c = _lines_of(_rel)
        if _c is None:
            _arts.append((_rel, 0))
        else:
            _arts.append((_rel, _c - 1 if _rel.endswith(".csv") else _c))
    _arts.append(("functions in async_entry.json that cannot be driven", len(_aed.get("functions") or {})))
    _miss2 = _mk_block("S0-ARTIFACTS", [f"- `{k}`: {_n(v)}" for k, v in _arts],
                       [_rm])
    if _miss2 is not None:
        ok(" the artefact row counts match the artefacts", not _miss2,
           (f"{len(_miss2)} differ - `--write-numbers`: " + "; ".join(_miss2[:3]))
           if _miss2 else f"{len(_arts)} match")

    _nb = [r for r in rows if (r.get("gate_src") or "") == "not-built"]
    _g0r = [r for r in rows if r["gate"] == "G0"]
    _unk = [r for r in rows if not r["gate"] and (r.get("gate_src") or "") != "not-built"]

    def _pre(rs, d):
        return sum(1 for r in rs if (r.get("file") or "").startswith(d))

    _gtab = [
        "| gate | functions |",
        "|---|---|",
        f"| **G0** | **{_n(len(_g0r))}** |",
        f"| G0 in `fs/nfsd` | {_n(_pre(_g0r, 'fs/nfsd/'))} |",
        f"| G0 in `fs/lockd` | {_n(_pre(_g0r, 'fs/lockd/'))} |",
        f"| G0 in `net/sunrpc` | {_n(_pre(_g0r, 'net/sunrpc/'))} |",
        f"| G1 | {_n(sum(1 for r in rows if r['gate'] == 'G1'))} |",
        f"| G2 | {_n(sum(1 for r in rows if r['gate'] == 'G2'))} |",
        f"| unknown | {_n(len(_unk))} |",
        f"| null (`not-built`) | {_n(len(_nb))} |",
    ]
    _miss4 = _mk_block("S0-GATES", _gtab, [_rm])
    if _miss4 is not None:
        ok(" the gate distribution table matches the artefacts", not _miss4,
           (f"{len(_miss4)} differ - `--write-numbers`: " + "; ".join(_miss4[:2]))
           if _miss4 else f"{len(_gtab)} rows match")

    _tot = len(rows) or 1

    def _pct(k):
        return f"{_n(k)} ({100 * k // _tot}%)"

    _reach = collections.Counter(r.get("reach") for r in rows)
    _keys = [
        ("gate", sum(1 for r in rows if r.get("gate"))),
        ("gate_src=measured", sum(1 for r in rows if r["gate_src"].startswith("measured"))),
        ("gate_src=structure", sum(1 for r in rows if r["gate_src"].startswith("structure"))),
        ("gate_src=graph", sum(1 for r in rows if r["gate_src"].startswith("graph"))),
        ("stage", sum(1 for r in rows if r.get("stage"))),
        ("stage_hint", sum(1 for r in rows if r.get("stage_hint"))),
        ("prog", sum(1 for r in rows if r.get("prog"))),
        ("ops", sum(1 for r in rows if r.get("ops"))),
        ("roots", sum(1 for r in rows if r.get("roots"))),
        ("roots truncated (roots_more>0)", sum(1 for r in rows if (r.get("roots_more") or 0) > 0)),
        ("path_id", sum(1 for r in rows if r.get("path_id"))),
        ("cov", sum(1 for r in rows if r.get("cov"))),
        ("postgate_in>0", sum(1 for r in rows if (r.get("postgate_in") or 0) > 0)),
    ]
    _klines = [f"- `{k}`: {_pct(v)}" for k, v in _keys]
    _klines.append("- `reach` grade: " + " · ".join(
        f"{g} {_n(_reach[g])}" for g in ("direct", "table", "approx", "measured-only",
                                         "not-built") if _reach[g]))
    _miss3 = _mk_block("S0-KEYS", _klines, [_rm])
    if _miss3 is not None:
        ok(" the narrowing keys are filled as the artefacts say", not _miss3,
           (f"{len(_miss3)} differ - `--write-numbers`: " + "; ".join(_miss3[:3]))
           if _miss3 else f"{len(_klines)} match")


if WRITE_NUM:
    print("\n=== wrote the number blocks (this is not verification) ===")
    print("  the five block checks **did not run** - comparing right after writing")
    print("  would be comparing with what was just overwritten, which cannot fail.")
    print("  Run verification and promotion again with no flag:  bin/06_verify.sh --promote")
    sys.exit(2)

print(f"\n{'=== verification passed ===' if fail == 0 else f'=== verification failed, {fail} ==='}")

_pending = [c for c in CANDS if (P / (c + ".new")).is_file()]
if PROMOTE:
    if fail:
        print(f"not promoting - leaving the {len(_pending)} candidates as they are: "
              f"{', '.join(c + '.new' for c in _pending)}")
    elif not _pending:
        print("no candidate to promote (the artefacts in place were the ones verified)")
    else:
        for c in _pending:
            os.replace(P / (c + ".new"), P / c)
            print(f"  promoted {c}.new -> {c}")
elif _pending:
    print(f"note: {len(_pending)} candidates are not promoted - "
          f"run `bin/06_verify.sh --promote` so that downstream sees them")
sys.exit(1 if fail else 0)
