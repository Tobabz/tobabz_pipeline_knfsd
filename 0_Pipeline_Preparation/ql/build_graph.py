#!/usr/bin/env python3
import os as _os
import sys as _sys
if _os.environ.get("PYTHONHASHSEED") != "0":
    _os.environ["PYTHONHASHSEED"] = "0"
    _os.execv(_sys.executable, [_sys.executable] + _sys.argv)
import csv
import json
import os
import sys
from collections import defaultdict, deque

BASE = os.environ.get("PREP") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(BASE, "work", "ql", "out")
EV = os.path.join(BASE, "evidence")
R = {}

csv.field_size_limit(10 ** 8)


def rd(name):
    with open(os.path.join(OUT, name + ".csv"), newline="") as fh:
        return [dict(x) for x in csv.DictReader(fh)]


def jl(path):
    out = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


FN = {}
for r in rd("q_fns"):
    k = r["k"]
    info = dict(name=r["name"], file=r["file"],
                s=int(r["s"]) if r["s"] else None,
                e=int(r["e"]) if r["e"] else None,
                dd=r["hd"] == "1", np=int(r["nparams"]), va=r["va"] == "1",
                ret=r["ret"], params=r["params"], macro=r["macro"])
    o = FN.get(k)
    if o is None:
        FN[k] = info
        continue
    if info["dd"] and not o["dd"]:
        FN[k] = info
    elif info["dd"] and o["dd"]:
        o["s"] = min(x for x in (o["s"], info["s"]) if x is not None)
        o["e"] = max(x for x in (o["e"], info["e"]) if x is not None)
    if info["macro"] and not FN[k]["macro"]:
        FN[k]["macro"] = info["macro"]

MACRO = {k for k, v in FN.items() if v["macro"]}
DEFINED = {k for k, v in FN.items() if v["dd"]}
R["fns_total_entities"] = len(FN)
R["fns_defined"] = len(DEFINED)
R["fns_undefined"] = len(FN) - len(DEFINED)
R["macro_artifacts_total"] = len(MACRO)
R["macro_artifacts_defined"] = len(MACRO & DEFINED)
R["macro_artifacts_undefined"] = len(MACRO - DEFINED)
mh = defaultdict(int)
for k in MACRO:
    mh[FN[k]["macro"]] += 1
R["macro_artifact_top_macros"] = sorted(mh.items(), key=lambda x: -x[1])[:18]

BYNAME = defaultdict(set)
for k in FN:
    BYNAME[FN[k]["name"]].add(k)
nm = defaultdict(set)
for k in DEFINED - MACRO:
    nm[FN[k]["name"]].add(k)
R["defined_nonmacro_name_collisions"] = sum(1 for v in nm.values() if len(v) > 1)


BUILTIN = {k for k, v in FN.items() if v["file"] == "(builtin)"}
R["compiler_builtin_fns"] = len(BUILTIN)
R["compiler_builtin_names"] = sorted(FN[k]["name"] for k in BUILTIN)


def live(k):
    return k in FN and k not in MACRO and k not in BUILTIN


def norm_t(t):
    t = t.replace("const ", " ").replace("volatile ", " ").replace("__restrict", " ")
    t = t.replace("restrict ", " ").replace("const", " ").replace("volatile", " ")
    t = " ".join(t.split())
    while " *" in t or "* " in t:
        t = t.replace(" *", "*").replace("* ", "*")
    return t.strip()


SIGC = {}


def fn_sig(k):
    v = SIGC.get(k)
    if v is None:
        f = FN[k]
        ps = [norm_t(x) for x in f["params"].split("|")] if f["params"] else []
        v = (norm_t(f["ret"]), ps, f["va"])
        SIGC[k] = v
    return v


PSC = {}


def parse_sig(s):
    if not s:
        return None
    v = PSC.get(s, 0)
    if v != 0:
        return v
    i = s.rfind("(")
    if i < 0 or not s.endswith(")"):
        v = None
    else:
        inner = s[i + 1:-1]
        v = (norm_t(s[:i]), [norm_t(x) for x in inner.split("|")] if inner else [])
    PSC[s] = v
    return v


def tcompat(a, b):
    if a == b:
        return True
    if a.endswith("*") and b.endswith("*") and ("void*" in (a, b)):
        return True
    if a in ("", "...") or b in ("", "..."):
        return True
    return False


def sig_match(k, expect, nargs):
    ret, ps, va = fn_sig(k)
    if expect is None:
        return nargs >= len(ps) if va else nargs == len(ps)
    eret, eps = expect
    if va:
        if len(eps) < len(ps):
            return False
    elif len(ps) != len(eps):
        return False
    if not tcompat(ret, eret):
        return False
    for i, p in enumerate(ps):
        if not tcompat(p, eps[i]):
            return False
    return True


STORE = defaultdict(set)
STORE_SITE = defaultdict(set)
STORE_BYLOC = defaultdict(set)
STORE_FILES = defaultdict(set)
for r in rd("q_stores"):
    STORE[r["k"]].add(r["tk"])
    STORE_SITE[(r["tk"], r["sfile"], int(r["sline"]))].add(r["k"])
    STORE_BYLOC[(r["sfile"], int(r["sline"]))].add((r["tk"], r["k"]))
    STORE_FILES[(r["k"], r["tk"])].add(r["sfile"])
R["store_site_facts"] = sum(len(v) for v in STORE.values())
R["store_slots"] = len(STORE)

ALIAS = defaultdict(set)
for r in rd("q_alias"):
    ALIAS[r["dstk"]].add(r["srck"])
R["fnptr_copy_facts"] = sum(len(v) for v in ALIAS.values())

ARGST = defaultdict(set)
for r in rd("q_argstores"):
    ARGST[(r["calleek"], int(r["argidx"]))].add(r["tk"])
R["fn_addr_as_arg_facts"] = sum(len(v) for v in ARGST.values())

PCALL = defaultdict(set)
PSTORE = defaultdict(set)
PFWD = defaultdict(set)
for r in rd("q_paramflow"):
    if r["kind"] == "call":
        PCALL[(r["fk"], int(r["idx"]))].add(int(r["sline"]))
    elif r["kind"] == "store":
        PSTORE[r["key"]].add((r["fk"], int(r["idx"])))
    elif r["kind"] == "fwd":
        ck, j = r["key"].rsplit("#", 1)
        PFWD[(ck, int(j))].add((r["fk"], int(r["idx"])))
R["param_called_slots"] = len(PCALL)
R["param_stored_facts"] = sum(len(v) for v in PSTORE.values())
R["param_forwarded_facts"] = sum(len(v) for v in PFWD.values())

CAND = defaultdict(set)
for k, fns in STORE.items():
    for f in fns:
        CAND[k].add((f, k))

for _ in range(10):
    ch = False
    for (ck, j), srcs in list(PFWD.items()):
        tgt = ARGST[(ck, j)]
        for fk, idx in srcs:
            add = ARGST.get((fk, idx))
            if add and (add - tgt):
                tgt |= add
                ch = True
    if not ch:
        break

for k, ps in PSTORE.items():
    for fk, idx in ps:
        for g in ARGST.get((fk, idx), ()):
            CAND[k].add((g, "arg:" + fk + ":" + str(idx)))

for _ in range(20):
    ch = False
    for dst, srcs in list(ALIAS.items()):
        for s in srcs:
            add = CAND.get(s)
            if add and (add - CAND[dst]):
                CAND[dst] |= add
                ch = True
    if not ch:
        break
R["resolved_slots_with_candidates"] = len(CAND)

decl_rows = []
for r in jl(os.path.join(EV, "entry_tables.jsonl")):
    if r.get("supported") is False or r.get("verified") is False:
        continue
    decl_rows.append(dict(table=r["table"], member=r["role"], fn=r["fn"],
                          file=r["file"], line=int(r["line"])))
for r in jl(os.path.join(EV, "ops_tables.jsonl")):
    if r.get("verified") is False:
        continue
    decl_rows.append(dict(table=r["table"], member=r.get("member", ""), fn=r["fn"],
                          file=r["file"], line=int(r["line"]),
                          inst=r.get("instance", "")))
R["declared_ops_rows_with_instance"] = sum(1 for d in decl_rows if d.get("inst"))

TABLEMAP = defaultdict(set)
DECLFN = {}
decl_unmatched, decl_matched, decl_alias = [], 0, []
_pos_rows = defaultdict(int)
for d in decl_rows:
    _pos_rows[(d["file"], d["line"])] += 1
for d in decl_rows:
    m = d["member"]
    t = d["table"]
    _inst = d.get("inst") or ""
    _tag = t + ("[" + _inst + "]" if _inst else "")
    via = _tag + ("." + m if m and not m.startswith("(") and not t.endswith("." + m) else "")
    hit = False
    for k in BYNAME.get(d["fn"], ()):
        slots = set()
        for dl in (0, -1, 1, -2, 2, -3, 3):
            slots = STORE_SITE.get((k, d["file"], d["line"] + dl), set())
            if slots:
                break
        for sl in slots:
            TABLEMAP[sl].add((k, via))
            hit = True
    if not hit:
        byloc = STORE_BYLOC.get((d["file"], d["line"]), set())
        if len(byloc) == 1 and _pos_rows[(d["file"], d["line"])] == 1:
            (k, sl), = byloc
            TABLEMAP[sl].add((k, via))
            hit = True
            decl_alias.append(dict(declared=d["fn"], actual=FN[k]["name"],
                                   file=d["file"], line=d["line"], slot=sl))
            DECLFN[(d["file"], d["line"], d["fn"])] = {k}
    if hit:
        decl_matched += 1
    else:
        decl_unmatched.append(d)
R["declared_rows"] = len(decl_rows)
R["declared_rows_matched_to_slot"] = decl_matched
R["declared_rows_matched_by_location_alias"] = decl_alias
R["declared_rows_unmatched"] = len(decl_unmatched)
R["declared_slots"] = len(TABLEMAP)
_um = defaultdict(int)
for d in decl_unmatched:
    _um[d["table"] + "." + str(d["member"])] += 1
R["declared_unmatched_by_table"] = dict(sorted(_um.items(), key=lambda x: -x[1]))
R["declared_unmatched_rows"] = decl_unmatched

OWNER_BY_FILE = (
    ("fs/nfsd/", "nfsd"),
    ("fs/lockd/", "nlm"),
    ("net/sunrpc/rpcb_clnt.c", "rpcbind"),
    ("net/sunrpc/auth_tls.c", "tls"),
    ("net/sunrpc/auth_gss/", "gss"),
)
VIA_OWNER = {}
for d in decl_rows:
    for pref, fam in OWNER_BY_FILE:
        if d["file"].startswith(pref):
            m = d.get("member") or ""
            t = d["table"] + ("[" + d["inst"] + "]" if d.get("inst") else "")
            VIA_OWNER[t + ("." + m if m and not m.startswith("(") and not t.endswith("." + m) else "")] = fam
            break
R["slot_vias_with_owner"] = len(VIA_OWNER)

def _fam_of_prog(tok):
    if tok.startswith("nlm"):
        return "nlm"
    if tok.startswith("nfs"):
        return "nfsd"
    return tok

_pd = {r["key"]: r["fn"] for r in jl(os.path.join(EV, "ops_tables.jsonl"))
       if r.get("verified") is not False and r["table"] == "svc_version" and r.get("member") == "vs_dispatch"}
_tp = {"nfsd_procedures2": "nfsd v2", "nfsd_procedures3": "nfsd v3",
       "nfsd_procedures4": "nfsd v4", "nfsd_acl_procedures2": "nfsacl v2",
       "nfsd_acl_procedures3": "nfsacl v3", "nlmsvc_procedures": "lockd v1-v4",
       "nlm4svc_procedures": "lockd v1-v4"}
VS_OF_TABLE = {t: _pd[p] for t, p in _tp.items() if p in _pd}
DISPATCHERS = set(VS_OF_TABLE.values())
PROC_TABLES = set(VS_OF_TABLE)
R["vs_dispatch_restriction"] = VS_OF_TABLE

edges = {}


def add_edge(ck, ek, kind, sline, via=None):
    if not live(ck) or not live(ek):
        return False
    key = (ck, ek, kind, sline, via or "")
    if key in edges:
        return False
    edges[key] = dict(caller=FN[ck]["name"], caller_file=FN[ck]["file"],
                      callee=FN[ek]["name"], callee_file=FN[ek]["file"],
                      kind=kind, site_line=sline)
    if via:
        edges[key]["via"] = via
    return True


nraw = ndrop_mac = ndrop_bi = 0
for r in rd("q_direct"):
    nraw += 1
    if r["ck"] in MACRO or r["ek"] in MACRO:
        ndrop_mac += 1
        continue
    if r["ck"] in BUILTIN or r["ek"] in BUILTIN:
        ndrop_bi += 1
        continue
    add_edge(r["ck"], r["ek"], "direct", int(r["sline"]))
R["direct_call_sites_raw"] = nraw
R["direct_sites_dropped_macro_artifact"] = ndrop_mac
R["direct_sites_dropped_compiler_builtin"] = ndrop_bi

unresolved = []
site_rows = rd("q_indirect")
R["indirect_call_sites_raw"] = len(site_rows)
st = defaultdict(int)

for r in site_rows:
    fk, key, sline = r["fk"], r["key"], int(r["sline"])
    expect = parse_sig(r["esig"])
    nargs = int(r["nargs"])
    etext = r["etext"][:120]

    if not live(fk):
        st["site_in_macro_artifact"] += 1
        continue

    def unres(reason):
        unresolved.append(dict(fn=FN[fk]["name"], file=FN[fk]["file"], line=sline,
                               expr=etext, reason=reason))
        st["unres_" + reason] += 1

    tgt = r.get("tgt", "")
    if tgt:
        st["exprcall_resolved_designator"] += 1
        if add_edge(fk, tgt, "direct", sline):
            st["exprcall_direct_edges"] += 1
        continue

    if not key:
        unres("macro_artifact" if r.get("mexp") == "1" else "other")
        continue

    if key.startswith("param:"):
        pk, idx = key[6:].rsplit(":", 1)
        pool = {(g, "arg:" + pk + ":" + idx) for g in ARGST.get((pk, int(idx)), ())}
        if not pool:
            unres("param_flow_unmodeled")
            continue
    else:
        pool = CAND.get(key)
        if not pool:
            unres("no_storage_site")
            continue

    decl_via = defaultdict(set)
    for g, via in TABLEMAP.get(key, ()):
        decl_via[g].add(via)
    for g, origin in pool:
        if origin != key:
            for gg, via in TABLEMAP.get(origin, ()):
                if gg == g:
                    decl_via[g].add(via)

    restrict = None
    if key.startswith("field:svc_procedure.pc_") and FN[fk]["name"] in DISPATCHERS:
        restrict = {t for t, d in VS_OF_TABLE.items() if d == FN[fk]["name"]}

    resolved = sigbad = deadbad = 0
    for g, origin in sorted(pool):
        if not live(g):
            deadbad += 1
            continue
        if not sig_match(g, expect, nargs):
            sigbad += 1
            continue
        resolved += 1
        vias = set(decl_via.get(g, ()))
        if restrict is not None and vias:
            keep = set()
            for v in vias:
                t = v.split(".")[0]
                if t in PROC_TABLES:
                    if t in restrict:
                        keep.add(v)
                else:
                    keep.add(v)
            if not keep:
                st["pc_restricted_targets"] += 1
                continue
            vias = keep
        if vias:
            for v in sorted(vias):
                if add_edge(fk, g, "table", sline, v):
                    st["edges_added_table"] += 1
        elif add_edge(fk, g, "approx", sline, key):
            st["edges_added_approx"] += 1
    if resolved == 0:
        if sigbad:
            unres("signature_mismatch")
        elif deadbad:
            unres("macro_artifact")
        else:
            unres("no_storage_site")
    else:
        st["sites_resolved"] += 1
        st["targets_resolved"] += resolved
        if key.startswith("param:"):
            st["sites_resolved_via_param_callback"] += 1
R["indirect_stats"] = dict(st)

EDGES = list(edges.values())
R["edges_total"] = len(EDGES)
R["edges_by_kind"] = {k: sum(1 for e in EDGES if e["kind"] == k)
                      for k in ("direct", "table", "approx")}

KEYOF = {(FN[k]["name"], FN[k]["file"]): k for k in FN}
ADJ = defaultdict(set)
RADJ = defaultdict(set)
EVIA = {}
KW = {"direct": 0, "table": 1, "approx": 2}
KN = {0: "direct", 1: "table", 2: "approx"}
EKIND = {}
for e in EDGES:
    a = KEYOF[(e["caller"], e["caller_file"])]
    b = KEYOF[(e["callee"], e["callee_file"])]
    ADJ[a].add(b)
    RADJ[b].add(a)
    if e.get("via"):
        EVIA.setdefault((a, b), set()).add(e["via"])
    w = KW[e["kind"]]
    if EKIND.get((a, b), 9) > w:
        EKIND[(a, b)] = w
R["edges_distinct_pairs"] = len(EKIND)
try:
    R["diag"] = rd("q_diag")[0]
except Exception as _e:
    R["diag"] = str(_e)
R["edges_to_undefined_callee"] = sum(1 for e in EDGES
                                     if KEYOF[(e["callee"], e["callee_file"])] not in DEFINED)

PROGMAP = {("nfsd", "2"): ["nfs2"], ("nfsd", "3"): ["nfs3"],
           ("nfsacl", "2"): ["nfsacl2"], ("nfsacl", "3"): ["nfsacl3"],
           ("nlockmgr", "1,3"): ["nlm1", "nlm3"], ("nlockmgr", "3"): ["nlm3"],
           ("nlockmgr", "4"): ["nlm4"],
           ("nlockmgr-callback", "1,3"): ["nlm-cb1", "nlm-cb3"],
           ("nlockmgr-callback", "4"): ["nlm-cb4"],
           ("nfs4_cb", "1"): ["nfs4-cb"], ("statd-client(NSM)", "1"): ["nsm1"]}

def decl_fns(r):
    out = [k for k in BYNAME.get(r["fn"], ()) if k in DEFINED and k not in MACRO]
    if out:
        return out
    al = DECLFN.get((r["file"], int(r["line"]), r["fn"]), set())
    return [k for k in al if k in DEFINED and k not in MACRO]


ET = jl(os.path.join(EV, "entry_tables.jsonl"))
entry_rows = [r for r in ET if r.get("supported") is not False and r.get("verified") is not False]
roots = {}
root_miss = []
ENTRY_FNS = set()
for r in entry_rows:
    lab = "%s:%s:%s" % (r["program"], r["version"], r["name"])
    cands = decl_fns(r)
    if not cands:
        why = "absent from DB"
        if r["fn"] in BYNAME:
            why = "macro artifact" if BYNAME[r["fn"]] & MACRO else "declaration only (no body in DB)"
        root_miss.append(dict(fn=r["fn"], table=r["table"], role=r["role"],
                              file=r["file"], line=r["line"], reason=why))
        continue
    if r["program"] == "nfsd" and r["version"] in ("4", "4.x"):
        prog = [p if p.startswith("nfs") else "nfs" + p
                for p in (r.get("minorversions") or ["4.0", "4.1", "4.2"])]
    else:
        prog = PROGMAP.get((r["program"], r["version"]), [r["program"] + r["version"]])
    ops = [r["name"]] if r["table"] in ("nfsd4_ops", "nfsd4_dec_ops", "nfsd4_enc_ops") else []
    e = roots.setdefault(lab, dict(fns=set(), prog=set(), ops=set()))
    e["fns"].update(cands)
    e["prog"].update(prog)
    e["ops"].update(ops)
    ENTRY_FNS.update(cands)
R["entry_rows_nonstub"] = len(entry_rows)
R["entry_rows_stub"] = sum(r.get("supported") is False for r in ET)
R["entry_rows_unverified"] = sum(r.get("verified") is False for r in ET)
R["entry_root_labels"] = len(roots)
R["entry_rows_unmappable"] = root_miss

RX_CB = [k for n in ("svc_data_ready", "svc_tcp_listen_data_ready")
         for k in BYNAME.get(n, ()) if k in DEFINED and k not in MACRO]
R["rx_callbacks"] = RX_CB
roots["net:rx"] = dict(fns=set(RX_CB), prog=set(), ops=set())

for _lab, _fn, _f in (("nfsd:kthread", "nfsd", "fs/nfsd/nfssvc.c"),
                      ("lockd:kthread", "lockd", "fs/lockd/svc.c")):
    _k = _fn + "@" + _f
    if _k in DEFINED and _k not in MACRO:
        roots[_lab] = dict(fns={_k}, prog=set(), ops=set())
    else:
        R.setdefault("kthread_root_missing", []).append(_k)

RXDIRS = ("net/ipv4/", "net/ipv6/", "net/core/")
back_d = {k: 0 for k in RX_CB}
back_par = {}
q = deque(RX_CB)
while q:
    u = q.popleft()
    for v in RADJ.get(u, ()):
        if v not in back_d:
            back_d[v] = back_d[u] + 1
            back_par[v] = (u, KN[EKIND[(v, u)]])
            q.append(v)
RX_IN = {k for k in back_d if k not in RX_CB and FN[k]["file"].startswith(RXDIRS)
         and k in DEFINED}
R["rx_backward_total"] = len(back_d) - len(RX_CB)
R["rx_ingress_net_fns"] = len(RX_IN)

ROOT_SET = set()
for e in roots.values():
    ROOT_SET |= e["fns"]

depth = {k: 0 for k in ROOT_SET}
q = deque(ROOT_SET)
order = list(ROOT_SET)
while q:
    u = q.popleft()
    for v in ADJ.get(u, ()):
        if v not in depth:
            depth[v] = depth[u] + 1
            order.append(v)
            q.append(v)

weak = {k: 0 for k in ROOT_SET}
par = {}
for u in order:
    if u in ROOT_SET:
        continue
    bw, bp, bk = 9, None, None
    for p in RADJ.get(u, ()):
        if depth.get(p) == depth[u] - 1:
            w = max(weak.get(p, 9), EKIND[(p, u)])
            if w < bw:
                bw, bp, bk = w, p, EKIND[(p, u)]
    weak[u] = bw if bw < 9 else 2
    if bp is not None:
        par[u] = (bp, KN[bk])

labs = sorted(roots)
LBIT = {l: 1 << i for i, l in enumerate(labs)}
mask = defaultdict(int)
for l in labs:
    b = LBIT[l]
    for k in roots[l]["fns"]:
        mask[k] |= b
_slot_subs = defaultdict(set)
for _e in EDGES:
    if _e["kind"] != "approx":
        continue
    _f = _e.get("callee_file") or ""
    _slot_subs[_e.get("via") or ""].add("/".join(_f.split("/")[:2]) if "/" in _f else _f)
GENERIC_SLOTS = {v for v, ss in _slot_subs.items() if v and len(ss) >= 3}
R["approx_slots_total"] = len(_slot_subs)
R["approx_slots_generic"] = len(GENERIC_SLOTS)
with open(os.path.join(EV, "generic_slots.csv"), "w") as _fh:
    _fh.write("slot,callee_subsystems,approx_edges\n")
    _cnt = defaultdict(int)
    for _e in EDGES:
        if _e["kind"] == "approx":
            _cnt[_e.get("via") or ""] += 1
    for _v in sorted(GENERIC_SLOTS, key=lambda x: -_cnt[x]):
        _fh.write(f'"{_v}",{len(_slot_subs[_v])},{_cnt[_v]}\n')

EDGE_OWNER = {}
for _e in EDGES:
    if _e["kind"] != "approx":
        continue
    _v = _e.get("via") or ""
    if _v not in GENERIC_SLOTS:
        continue
    _ck = KEYOF.get((_e["caller"], _e["caller_file"]))
    _ek = KEYOF.get((_e["callee"], _e["callee_file"]))
    _fams = set()
    for _sf in STORE_FILES.get((_v, _ek), ()):
        for _pref, _fam in OWNER_BY_FILE:
            if _sf.startswith(_pref):
                _fams.add(_fam)
                break
    if len(_fams) == 1:
        EDGE_OWNER[(_e["caller"], _e["callee"])] = next(iter(_fams))
R["generic_edges_with_owner"] = len(EDGE_OWNER)

APPROX_VIA = defaultdict(set)
for _e in EDGES:
    if _e["kind"] == "approx":
        APPROX_VIA[(_e["caller"], _e["callee"])].add(_e.get("via") or "")

LAB_FAMS = {l: {_fam_of_prog(t) for t in roots[l]["prog"]} for l in labs}
_FREE = 0
for l in labs:
    if not LAB_FAMS[l]:
        _FREE |= LBIT[l]

def _allowed(u, v, bits):
    owners = set()
    eo = EDGE_OWNER.get((FN[u]["name"], FN[v]["name"]))
    if eo:
        owners.add(eo)
    vias = EVIA.get((u, v))
    if not vias:
        return bits & _keep_for(owners, bits) if owners else bits
    dec = {VIA_OWNER[x] for x in vias if x in VIA_OWNER}
    if dec and len(dec) == len(vias):
        owners |= dec
    elif not owners:
        return bits
    return bits & _keep_for(owners, bits)


def _keep_for(owners, bits):
    keep = _FREE
    for l in labs:
        if bits & LBIT[l] and (LAB_FAMS[l] & owners):
            keep |= LBIT[l]
    return keep

_restricted = 0
wl = deque(mask)
inq = set(mask)
while wl:
    u = wl.popleft()
    inq.discard(u)
    mu = mask[u]
    for v in ADJ.get(u, ()):
        mv = _allowed(u, v, mu)
        if mv != mu:
            _restricted += 1
        if mask[v] | mv != mask[v]:
            mask[v] |= mv
            if v not in inq:
                inq.add(v)
                wl.append(v)
R["shared_slot_restricted_propagations"] = _restricted

REACHED = set(depth)
R["reachable_nodes"] = len(REACHED)
R["reachable_defined"] = len(REACHED & DEFINED)
R["defined_nonmacro_total"] = len(DEFINED - MACRO)


def fwd_hops(k):
    chain = []
    cur = k
    while True:
        p = par.get(cur)
        if p is None:
            chain.append((FN[cur]["name"], "root"))
            break
        chain.append((FN[cur]["name"], p[1]))
        cur = p[0]
    chain.reverse()
    return [dict(fn=n, kind=kk) for n, kk in chain]


def back_hops(k):
    hops = [dict(fn=FN[k]["name"], kind="root")]
    cur = k
    while cur in back_par:
        nxt, kd = back_par[cur]
        hops.append(dict(fn=FN[nxt]["name"], kind=kd))
        cur = nxt
    return hops


paths, reach = [], []
PATHBY = {}
pid = 0
ALLROWS = (REACHED & DEFINED) | RX_IN
for k in sorted(ALLROWS, key=lambda x: (FN[x]["file"], FN[x]["s"] or 0, FN[x]["name"])):
    if k in REACHED:
        d, w, hops = depth[k], weak[k], fwd_hops(k)
        ls = [l for l in labs if mask[k] & LBIT[l]]
        if k in RX_IN and "net:rx" not in ls:
            ls.append("net:rx")
    else:
        hops = back_hops(k)
        d = back_d[k]
        w = max([KW[h["kind"]] for h in hops if h["kind"] != "root"] or [0])
        ls = ["net:rx"]
    pid += 1
    p = "p%04d" % pid
    paths.append(dict(path_id=p, fn=FN[k]["name"], hops=hops))
    PATHBY[p] = hops
    prog, ops = set(), set()
    for l in ls:
        prog |= roots[l]["prog"]
        ops |= roots[l]["ops"]
    lso = sorted(ls, key=lambda x: (0 if x == "net:rx" else (1 if x.count(":") == 2 else 2), x))
    _gen = False
    _hops = fwd_hops(k)
    for _i, _h in enumerate(_hops):
        if _h["kind"] == "approx" and _i > 0:
            if APPROX_VIA.get((_hops[_i - 1]["fn"], _h["fn"]), set()) & GENERIC_SLOTS:
                _gen = True
                break
    row = dict(fn=FN[k]["name"], file=FN[k]["file"], line=[FN[k]["s"], FN[k]["e"]],
               roots=lso[:8], min_depth=d, weakest_edge=KN[w], path_id=p,
               via_generic=_gen)
    if len(ls) > 8:
        row["roots_more"] = len(ls) - 8
    pl = sorted(prog)
    row["prog"] = pl[:16]
    if len(pl) > 16:
        row["prog_more"] = len(pl) - 16
    if ops:
        ol = sorted(ops)
        row["ops"] = ol[:16]
        if len(ol) > 16:
            row["ops_more"] = len(ol) - 16
    reach.append(row)

R["reach_rows"] = len(reach)
for kk in ("direct", "table", "approx"):
    R["reach_weakest_" + kk] = sum(1 for x in reach if x["weakest_edge"] == kk)
dh = defaultdict(int)
for x in reach:
    dh[x["min_depth"]] += 1
R["reach_depth_hist"] = dict(sorted(dh.items())[:16])

V = {}
rpos = {(x["fn"], x["file"]): x for x in reach}
bad = []
for r in entry_rows:
    cands = decl_fns(r)
    if not cands:
        bad.append(dict(fn=r["fn"], table=r["table"], role=r["role"],
                        file=r["file"], line=r["line"],
                        reason="not a defined non-artifact function in DB"))
        continue
    ok = False
    for k in cands:
        x = rpos.get((FN[k]["name"], FN[k]["file"]))
        if x and x["min_depth"] <= 1:
            ok = True
    if not ok:
        bad.append(dict(fn=r["fn"], table=r["table"], role=r["role"], reason="reach depth > 1 or absent"))
V["entry_coverage_failures"] = bad
V["entry_coverage_checked"] = len(entry_rows)

WANT = [("svc_recv", "svc_handle_xprt"), ("svc_handle_xprt", "svc_tcp_recvfrom"),
        ("svc_handle_xprt", "svc_process"), ("svc_process", "svc_process_common"),
        ("svc_process_common", "svc_authenticate"), ("svc_process_common", "svc_set_client"),
        ("svc_process_common", "nfsd_dispatch"), ("nfsd_dispatch", "nfsd4_proc_compound"),
        ("nfsd4_proc_compound", "nfsd4_open"), ("nfsd4_open", "fh_verify")]
byname_edge = defaultdict(list)
for e in EDGES:
    byname_edge[(e["caller"], e["callee"])].append(e)
V["known_paths"] = []
for a, b in WANT:
    got = byname_edge.get((a, b), [])
    V["known_paths"].append(dict(edge=a + " -> " + b,
                                 found=len(got) > 0,
                                 kinds=sorted({g["kind"] for g in got}),
                                 via=sorted({g.get("via", "") for g in got if g.get("via")}),
                                 sites=sorted({g["site_line"] for g in got})[:4]))
V["known_paths_missing"] = [x["edge"] for x in V["known_paths"] if not x["found"]]

indeg = defaultdict(set)
for e in EDGES:
    indeg[(e["callee"], e["callee_file"])].add((e["caller"], e["caller_file"], e["kind"]))
hub = []
for kk, v in sorted(indeg.items(), key=lambda x: -len({(a, b) for a, b, _ in x[1]}))[:10]:
    cs = {(a, b) for a, b, _ in v}
    hub.append(dict(fn=kk[0], file=kk[1], callers=len(cs),
                    by_kind={z: len({(a, b) for a, b, c in v if c == z}) for z in
                             ("direct", "table", "approx")}))
V["top_indegree"] = hub

PL = jl(os.path.join(EV, "pipeline.jsonl"))
pl_fns = []
for r in PL:
    if r.get("verified") is False:
        continue
    if r["fn"] not in [x[0] for x in pl_fns]:
        pl_fns.append((r["fn"], r["stage"]))
pl_stat = []
for fn, stage in pl_fns:
    ks = [k for k in BYNAME.get(fn, ()) if k in DEFINED and k not in MACRO]
    if not ks:
        pl_stat.append(dict(fn=fn, stage=stage, state="absent-from-db"))
        continue
    best_row = None
    for k in ks:
        x = rpos.get((FN[k]["name"], FN[k]["file"]))
        if x and (best_row is None or x["min_depth"] < best_row["min_depth"]):
            best_row = x
    if best_row is None:
        pl_stat.append(dict(fn=fn, stage=stage, state="unreachable"))
    else:
        pl_stat.append(dict(fn=fn, stage=stage, state="reachable",
                            depth=best_row["min_depth"], weakest=best_row["weakest_edge"],
                            roots=best_row["roots"][:3]))
V["pipeline_coverage"] = pl_stat
V["pipeline_unreachable"] = [x["fn"] for x in pl_stat if x["state"] != "reachable"]

BD = jl(os.path.join(EV, "boundary.jsonl"))
bd = []
for fn in sorted({r["fn"] for r in BD if r.get("verified") is not False}):
    ks = [k for k in BYNAME.get(fn, ()) if k in DEFINED and k not in MACRO]
    x = None
    for k in ks:
        y = rpos.get((FN[k]["name"], FN[k]["file"]))
        if y and (x is None or y["min_depth"] < x["min_depth"]):
            x = y
    bd.append(dict(fn=fn, reachable=x is not None,
                   depth=(x or {}).get("min_depth"), weakest=(x or {}).get("weakest_edge")))
V["boundary_coverage"] = bd

handoff = defaultdict(set)
for (ck, i), gs in ARGST.items():
    if ck not in DEFINED:
        handoff[(FN.get(ck, {}).get("name", ck), i)] |= gs
V["handoff_to_undefined_callee"] = [
    dict(callee=k[0], arg=k[1], n_fns=len(v), sample=sorted(FN[g]["name"] for g in v)[:5])
    for k, v in sorted(handoff.items(), key=lambda x: -len(x[1]))[:15]]
V["handoff_slots_total"] = len(handoff)
V["handoff_fns_total"] = len(set().union(*handoff.values())) if handoff else 0

called_slots = set()
for r in site_rows:
    if r["key"]:
        called_slots.add(r["key"])
for ck in list(called_slots):
    for _g, origin in CAND.get(ck, ()):
        called_slots.add(origin)
dead_slot_fns = set()
for k, fns in STORE.items():
    if k not in called_slots and not k.startswith("gvar:__UNIQUE_ID"):
        dead_slot_fns |= {g for g in fns if live(g) and g in DEFINED}
V["fns_in_slots_never_called_in_db"] = len(dead_slot_fns)

awk = defaultdict(int)
for x in reach:
    if x["weakest_edge"] != "approx":
        continue
    hs = PATHBY[x["path_id"]]
    for i in range(1, len(hs)):
        if hs[i]["kind"] == "approx":
            awk[hs[i - 1]["fn"] + " -> " + hs[i]["fn"]] += 1
            break
V["approx_weakest_first_edge_top"] = sorted(awk.items(), key=lambda z: -z[1])[:12]

SCOPE = ("fs/nfsd/", "fs/lockd/", "net/sunrpc/", "fs/exportfs/", "fs/nfs_common/",
         "net/handshake/")
dead_scope = defaultdict(set)
for k, fns in STORE.items():
    if k in called_slots or k.startswith("gvar:__UNIQUE_ID"):
        continue
    for g in fns:
        if live(g) and g in DEFINED and FN[g]["file"].startswith(SCOPE):
            dead_scope[k].add(FN[g]["name"])
V["nfs_scope_dead_slots"] = [
    dict(slot=k, n=len(v), fns=sorted(v)[:6])
    for k, v in sorted(dead_scope.items(), key=lambda z: -len(z[1]))[:20]]
V["nfs_scope_dead_slot_count"] = len(dead_scope)

def area(f):
    if f.startswith(("fs/nfsd/", "fs/lockd/", "fs/exportfs/", "fs/nfs_common/")):
        return "nfs"
    if f.startswith("net/sunrpc/"):
        return "sunrpc"
    if f.startswith(("net/ipv4/netfilter/", "net/ipv6/netfilter/")):
        return "netfilter"
    if f.startswith(("net/ipv4/", "net/ipv6/", "net/core/")):
        return "net"
    if f.startswith("net/handshake/"):
        return "handshake"
    return "other"


ar = defaultdict(lambda: defaultdict(int))
for x in reach:
    ar[area(x["file"])][x["weakest_edge"]] += 1
V["reach_weakest_by_area"] = {k: dict(v) for k, v in sorted(ar.items())}
V["reach_rows_by_area"] = {k: sum(v.values()) for k, v in sorted(ar.items())}

ur = defaultdict(int)
for u in unresolved:
    ur[u["reason"]] += 1
V["unresolved_by_reason"] = dict(ur)
V["unresolved_total"] = len(unresolved)
uf = defaultdict(int)
for u in unresolved:
    uf[u["file"]] += 1
V["unresolved_top_files"] = sorted(uf.items(), key=lambda x: -x[1])[:12]
EXPECTED_OFF_TABLES = {
    "nfsd_procedures2", "nfsd_acl_procedures2",
}
_unexplained = [b for b in bad if b.get("table") not in EXPECTED_OFF_TABLES]
V["entry_coverage_expected_off"] = len(bad) - len(_unexplained)
V["entry_coverage_unexplained"] = _unexplained
V["_expected_off_tables"] = sorted(EXPECTED_OFF_TABLES)

BLOCKING = {
    "entry_coverage_unexplained": _unexplained,
    "known_paths_missing": V["known_paths_missing"],
}
V["blocking"] = {k: len(v) for k, v in BLOCKING.items()}
V["not_an_upper_bound"] = {
    "unresolved_indirect_calls": V["unresolved_total"],
    "fns_in_slots_never_called_in_db": V["fns_in_slots_never_called_in_db"],
    "pipeline_unreachable": V["pipeline_unreachable"],
    "_why": "as long as an indirect call is unresolved, E2 is not 'nothing missed'. "
            "The measured counterexample is a measured-only row of the map - a (function, file) "
            "pair that was observed running but is not in the E2 reach.",
}

R["verification"] = V

def wjl(name, rows):
    p = os.path.join(EV, name)
    with open(p, "w") as fh:
        for x in rows:
            fh.write(json.dumps(x, ensure_ascii=False, separators=(",", ":")) + "\n")
    return dict(file=name, rows=len(rows), bytes=os.path.getsize(p))


R["written"] = [
    wjl("edges.jsonl", sorted(EDGES, key=lambda e: (e["caller_file"], e["caller"],
                                                    e["site_line"], e["callee"], e["kind"]))),
    wjl("reach.jsonl", reach),
    wjl("unresolved.jsonl", sorted(unresolved, key=lambda x: (x["file"], x["line"]))),
    wjl("paths.jsonl", paths),
]

with open(os.path.join(OUT, "report.json"), "w") as fh:
    json.dump(R, fh, indent=1, default=list)
print(json.dumps(R, indent=1, default=list))

_bl = {k: v for k, v in BLOCKING.items() if v}
if _bl:
    sys.stderr.write("\nverification failed:\n")
    for k, v in sorted(_bl.items()):
        sys.stderr.write("  %s: %d  example: %s\n" % (k, len(v), str(v[:2])[:200]))
    if not os.environ.get("BG_ALLOW_FAIL"):
        sys.stderr.write("  (set BG_ALLOW_FAIL=1 once you have checked why)\n")
        sys.exit(1)
    sys.stderr.write("  BG_ALLOW_FAIL=1 - recording it and going on\n")
