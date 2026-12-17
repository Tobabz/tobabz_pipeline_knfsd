#!/usr/bin/env python3
import sys, json, pathlib, collections

PREP = pathlib.Path(sys.argv[1])
EV = PREP / "evidence"
G = EV / "gcov"
OUT = PREP / "surface.jsonl.new"
OUT_FINAL = PREP / "surface.jsonl"
MET = PREP / "surface_meta.json.new"
OUT_Q = PREP / "work/ql/out"

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import scopelib


def load_scope(prep):
    return scopelib.prefixes(prep)

def jl(p, need):
    rows = []
    with open(p) as fh:
        for i, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            miss = [k for k in need if k not in r]
            if miss:
                sys.exit(f"{p.name}:{i} required field missing {miss} - the schema changed. Stopping rather than guessing.")
            rows.append(r)
    return rows

reach = jl(EV / "reach.jsonl", ["fn", "file", "line", "roots", "min_depth", "weakest_edge", "path_id"])
entry = jl(EV / "entry_tables.jsonl", ["program", "version", "role", "fn", "file", "line"])
pipe = jl(EV / "pipeline.jsonl", ["stage", "fn", "file"])
bound = jl(EV / "boundary.jsonl", ["id", "kind", "fn", "file"])
edges = jl(EV / "edges.jsonl", ["caller", "callee", "kind"])
print(f"input: reach {len(reach)}, entry {len(entry)}, pipeline {len(pipe)}, boundary {len(bound)}, edges {len(edges)}")

PRE = ["clean-PA-T", "clean-PA-H", "clean-PA-C", "clean-PA-N", "clean-PA-M",
       "clean-PA-CB", "clean-PA-UDP",
       "clean-PA-6T", "clean-PA-6H", "clean-PA-6C", "clean-PA-6N", "clean-PA-6UDP"]
PREU = ["PA-U"]
POST = ["QA-v4ops", "QA-raw4", "QA-v3", "QA-acl", "QA-nlm", "QA-v41", "QA-multi", "QA-async",
        "QA-pynfs",
        "QA-6", "S0-nlm1", "S0-nlm3", "S0-nlm4", "S0-nfs3", "S0-nfs4"]
V6_SETS = {"PA-6T", "PA-6H", "PA-6C", "PA-6N", "PA-6UDP", "QA-6"}

ALL_SETS = PRE + PREU + POST
BASE_LABELS = ["clean-baseline", "post-baseline", "baseline-long", "baseline"]
REPEAT_SUFFIX = ("", ".r2", ".r3")

_nosrc = collections.Counter()
_unnormalized = []
_durations = {}


def _meta(label):
    p = G / f"{label}.meta.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except ValueError:
        sys.exit(f"cannot read {p.name} - stopping rather than guessing the measurement metadata")


def _raw(label):
    p = G / f"{label}.funcs.jsonl"
    if not p.exists():
        return None
    out = {}
    for line in open(p):
        r = json.loads(line)
        if "fn" not in r or not r.get("calls"):
            continue
        src = r.get("src")
        if not src:
            _nosrc[label] += 1
            continue
        for k in ((r["fn"], src), (r["fn"], None)):
            out[k] = max(out.get(k, 0), r["calls"])
    return out


def _points(label):
    pts = []
    for suf in REPEAT_SUFFIX:
        lbl = label + suf
        c = _raw(lbl)
        if c is None:
            continue
        m = _meta(lbl)
        if m is not None and m.get("rc") not in (0, None):
            sys.exit(f"{lbl}: the probe ended with rc={m['rc']} - a failed measurement is not "
                     f"written as a successful one. Measure it again")
        sec = (m or {}).get("seconds")
        if not sec:
            _unnormalized.append(lbl)
            continue
        pts.append((int(sec), c))
    return pts


def _series(label, how):
    out, nrep, secs = None, 0, []
    for suf in REPEAT_SUFFIX:
        lbl = label + suf
        c = _raw(lbl)
        if c is None:
            continue
        m = _meta(lbl)
        if m is not None and m.get("rc") not in (0, None):
            sys.exit(f"{lbl}: the probe ended with rc={m['rc']} - a failed measurement is not "
                     f"written as a successful one. Measure it again")
        sec = (m or {}).get("seconds")
        if not sec:
            _unnormalized.append(lbl)
            sec = None
        secs.append(sec)
        v = {k: (n / sec if sec else float(n)) for k, n in c.items()}
        nrep += 1
        if out is None:
            out = v
        elif how == "min":
            out = {k: min(x, v.get(k, 0.0)) for k, x in out.items()}
        else:
            for k, x in v.items():
                out[k] = max(out.get(k, 0.0), x)
    if out:
        out = {k: x for k, x in out.items() if x > 0}
    return out, nrep, secs


base = {}
_bases = []
for lbl in BASE_LABELS:
    v, nrep, secs = _series(lbl, "max")
    if v is None:
        continue
    for k, x in v.items():
        base[k] = max(base.get(k, 0.0), x)
    _bases.append(f"{lbl}×{nrep}")
    _durations[lbl] = secs
if not base:
    sys.exit("no baseline gcov - the clean background cannot be separated")
print(f"  baseline union (max) {len(base)} keys ({' + '.join(_bases)})")

BASEFIT_LABELS = ["basefit-t1", "basefit-t10", "basefit-t30", "basefit-t120"]

_base_pts = []
for lbl in BASEFIT_LABELS + BASE_LABELS:
    for t, c in _points(lbl):
        _base_pts.append((t, c))
_base_ts = sorted({t for t, _c in _base_pts})

base_fit = {}
base_margin = {}
_base_obs = {}
if len(_base_ts) >= 2:
    _keys = set()
    for _t, _c in _base_pts:
        _keys |= set(_c)
    for k in _keys:
        pts = [(t, float(c.get(k, 0))) for t, c in _base_pts]
        _base_obs[k] = pts
        n = len(pts)
        sx = sum(t for t, _ in pts); sy = sum(y for _, y in pts)
        sxx = sum(t * t for t, _ in pts); sxy = sum(t * y for t, y in pts)
        den = n * sxx - sx * sx
        a = b = 0.0
        if den:
            b = (n * sxy - sx * sy) / den
            a = (sy - b * sx) / n
        if b < 0:
            b = 0.0
            a = max(y for _, y in pts)
        if a < 0:
            a = 0.0
            b = max((y / t) for t, y in pts if t)
        base_fit[k] = (a, b)
        base_margin[k] = max([0.0] + [y - (a + b * t) for t, y in pts])
    print(f"  baseline fixed-cost fit {len(base_fit)} keys "
          f"(idle window lengths {_base_ts} s, {len(_base_pts)} points)")
else:
    sys.exit("the baseline has only one window length "
             f"({_base_ts} s) - the fixed cost cannot be told from the rate. "
             "Measure idle windows of different lengths first with `probes/run_e3.sh basefit` "
             "")


def _expected(k, t):
    a, b = base_fit.get(k, (0.0, 0.0))
    exp = a + b * t + base_margin.get(k, 0.0)
    for _t, _y in _base_obs.get(k, ()):
        if _t <= t and _y > exp:
            exp = _y
    return exp

sets, reps = {}, {}
excess = {}
for lbl in ALL_SETS:
    v, nrep, secs = _series(lbl, "min")
    if v is None:
        sys.exit(f"{lbl}.funcs.jsonl is missing - one of the {len(ALL_SETS)} expected sets is "
                 f"empty. The map is not built without that set's measurement. "
                 f"Run bin/04_gcov.sh {lbl} first")
    sets[lbl], reps[lbl] = v, nrep
    _durations[lbl] = secs
    _ex = None
    for t, c in _points(lbl):
        cur = {}
        for k, n in c.items():
            d = float(n) - _expected(k, t)
            if d > 0:
                cur[k] = d
        _ex = cur if _ex is None else {k: min(x, cur.get(k, 0.0))
                                       for k, x in _ex.items()}
    excess[lbl] = {k: x for k, x in (_ex or {}).items() if x > 0}

if _nosrc:
    sys.exit("a gcov record has no `src` (the full source path): "
             + ", ".join(f"{k}:{v} rows" for k, v in _nosrc.most_common(5))
             + " - 04_gcov.sh was changed to write it. "
               "`for t in evidence/gcov/*.tar.gz; do bin/04_gcov.sh \"$(basename $t .tar.gz)\"; done` "
               "Run it again. The basename is not used instead - that was the cause of misattribution")

_single = sorted(l for l in ALL_SETS if reps[l] < 2)
print(f"gcov: baseline {len(base)}, {len(sets)} sets "
      f"(measured twice or more {len(ALL_SETS) - len(_single)}/{len(ALL_SETS)})")
if _single:
    print(f"  warning: {len(_single)} sets measured only once - {', '.join(_single[:6])}"
          f"{' …' if len(_single) > 6 else ''}")
if _unnormalized:
    print(f"  warning: {len(sorted(set(_unnormalized)))} sets with an unknown duration - "
          f"the baseline subtraction falls back to comparing call counts **without time "
          f"normalisation**. run_e3.sh writes the .meta.json")


def _key(fn, file):
    return (fn, file) if file else (fn, None)

cov_fn = {}
line_pct = {}
for lbl in ["clean-baseline"] + PRE + POST:
    p = G / f"{lbl}.funcs.jsonl"
    if not p.exists():
        continue
    for line in open(p):
        r = json.loads(line)
        if "fn" in r:
            src = r.get("src") or None
            lt, bt = r.get("lines_total") or 0, r.get("br_total") or 0
            v = [round(100 * (r.get("lines_exec") or 0) / lt) if lt else None,
                 round(100 * (r.get("br_taken") or 0) / bt) if bt else None]
            for k in ((r["fn"], src), (r["fn"], None)):
                old = cov_fn.get(k)
                cov_fn[k] = v if old is None else [
                    max(x for x in (old[i], v[i]) if x is not None) if (old[i] is not None or v[i] is not None) else None
                    for i in (0, 1)]
        elif "_file" in r and r.get("lines_total"):
            line_pct[r.get("src") or r["_file"].rsplit("/", 1)[-1]] = \
                round(100 * r["lines_exec"] / r["lines_total"])

def cov_of(fn, file=None):
    k = _key(fn, file)
    if k not in cov_fn:
        k = (fn, None)
        if k not in cov_fn:
            return None
    return cov_fn[k]

def reached_in(fn, labels, file):
    k = _key(fn, file)
    if k[1] is None:
        return []
    return [l for l in labels if excess.get(l, {}).get(k, 0.0) > 0]

POSTGATE = OUT_Q / "q_postgate.csv"
if not POSTGATE.is_file():
    sys.exit(f"{POSTGATE} is missing - without it G2 quietly becomes 0.\n"
             f"  bash bin/10_evidence.sh restore   (restores from evidence/ql/extract.tar.gz)")
import csv as _csv2
with open(POSTGATE, newline="") as _f:
    pg_sites = {(_r["caller_fn"], _r["callee_fn"], int(_r["site_line"]))
                for _r in _csv2.DictReader(_f)}
if not pg_sites:
    sys.exit(f"{POSTGATE} is empty - there is no basis for the G2 decision. Check the extraction")

in_edges = collections.defaultdict(list)
for e in edges:
    in_edges[e["callee"]].append((e["caller"], e["callee"], e.get("site_line") or -1))

g2set = {c for _, c, _ in pg_sites if not c.startswith("__builtin")}
_it = 0
while True:
    _it += 1
    drop = {fn for fn in g2set
            if not all(e in pg_sites or e[0] in g2set for e in in_edges[fn])}
    if not drop:
        break
    g2set -= drop
print(f"G2 post-gate sites {len(pg_sites)} -> dominating fixed point {len(g2set)} functions ({_it} iterations)")

pg_in = collections.Counter(c for _, c, _ in pg_sites)

entry_fn = collections.defaultdict(list)
for r in entry:
    if r.get("supported") is not False and r.get("verified") is not False:
        entry_fn[r["fn"]].append(r)
STAGE_ORDER = ["P1", "P2", "P3", "P4", "P5", "P6", "Q1", "Q2", "Q3", "Q4", "Q5", "Q6"]
STAGE_RANK = {s: i for i, s in enumerate(STAGE_ORDER)}
def _norm(st):
    if st == "post":
        sys.exit("pipeline.jsonl has a stage outside the enum, 'post' - write it as one of P1-P6 or Q1-Q6")
    return st

stages_of = collections.defaultdict(set)
for r in pipe:
    if r.get("verified") is False:
        continue
    st = _norm(r["stage"])
    if st in STAGE_RANK:
        stages_of[r["fn"]].add(st)

ROLE_STAGE = {"pc_decode": "Q1", "dec": "Q1", "pc_func": "Q2",
              "pc_encode": "Q5", "enc": "Q5", "enc_attr": "Q5",
              "pc_release": "Q5", "op_release": "Q5", "op_rsize_bop": "Q5",
              "cb_enc": "Q6", "cb_dec": "Q6"}

OP_Q2 = {
    "OP_EXCHANGE_ID", "OP_CREATE_SESSION", "OP_DESTROY_SESSION", "OP_DESTROY_CLIENTID",
    "OP_BIND_CONN_TO_SESSION", "OP_SEQUENCE", "OP_BACKCHANNEL_CTL", "OP_RECLAIM_COMPLETE",
    "OP_SETCLIENTID", "OP_SETCLIENTID_CONFIRM", "OP_RENEW", "OP_RELEASE_LOCKOWNER",
}
OP_Q3 = {
    "OP_PUTFH", "OP_PUTROOTFH", "OP_PUTPUBFH", "OP_GETFH", "OP_SAVEFH", "OP_RESTOREFH",
    "OP_LOOKUP", "OP_LOOKUPP", "OP_SECINFO", "OP_SECINFO_NO_NAME",
}
for r in entry:
    if r.get("supported") is False or r.get("verified") is False:
        continue
    role = r.get("role")
    if role == "op_func":
        d = r.get("designator") or ""
        st = "Q2" if d in OP_Q2 else ("Q3" if d in OP_Q3 else "Q4")
    else:
        st = ROLE_STAGE.get(role)
    if st:
        stages_of[r["fn"]].add(st)

for fn in ("fh_verify", "__fh_verify", "nfsd_set_fh_dentry", "nfsd_permission",
           "rqst_exp_find", "exp_find", "check_security_flavor"):
    stages_of[fn].add("Q3")

def _earliest(sts):
    return min(sts, key=lambda s: STAGE_RANK[s])

stage_of = {fn: _earliest(sts) for fn, sts in stages_of.items() if sts}
paths = {}
pp = EV / "paths.jsonl"
if pp.exists():
    for line in open(pp):
        j = json.loads(line)
        paths[j["path_id"]] = [h.get("fn") for h in j.get("hops", [])]
def _subsys(f):
    return "/".join((f or "").split("/")[:2])

fn_file = {r["fn"]: (r.get("file") or "") for r in reach}

def stage_for(fn, path_id, file=""):
    if fn in stage_of:
        sts = sorted(stages_of[fn], key=lambda x: STAGE_RANK[x])
        return stage_of[fn], sts, "declared", None, None, None
    mysub = _subsys(file)
    hops = paths.get(path_id, [])
    for i in range(len(hops) - 1, -1, -1):
        h = hops[i]
        if h in stage_of and _subsys(fn_file.get(h, "")) == mysub:
            return None, [], "inherited", stage_of[h], h, len(hops) - 1 - i
    return None, [], None, None, None, None
bykind = collections.defaultdict(set)
for r in bound:
    if r.get("verified") is False:
        continue
    bykind[r["kind"]].add(r["fn"])

off_fns = set()
for r in entry:
    if r.get("supported") is False:
        off_fns.add(r["fn"])

alloc_fail_fns = set()
_u2csv = EV / "u2_candidates.csv"
if _u2csv.exists():
    import csv as _csv
    with open(_u2csv) as _f:
        alloc_fail_fns = {r["fn"] for r in _csv.DictReader(_f)
                          if r.get("verdict") == "exclusive"}

async_fns = {f for f, st in stage_of.items() if st == "Q6"}

SCOPE = load_scope(PREP)
def in_scope(f):
    return scopelib.in_scope(f, SCOPE, PREP)

_CD = G / "_dirs.json"
if not _CD.is_file():
    sys.exit(f"{_CD} is missing - run bin/04_gcov.sh again. Without the collection list, "
             "'no record' cannot be told apart from 'not measured'")
_cdj = json.loads(_CD.read_text())
COV_DIRS = frozenset(_cdj["dirs"])
COV_NO_GCNO = frozenset(_cdj.get("no_gcno") or [])


def _ql_extract():
    p = EV / "ql" / "MANIFEST.json"
    if not p.is_file():
        return None
    import hashlib
    m = json.loads(p.read_text())
    h = hashlib.sha256()
    for k in sorted(m.get("files") or {}):
        h.update(k.encode())
        h.update(m["files"][k]["sha256"].encode())
    return {"snapshot_utc": m.get("snapshot_utc"),
            "codeql_version": m.get("codeql_version"),
            "files": len(m.get("files") or {}),
            "digest": "sha256:" + h.hexdigest()[:16]}


def cov_attempted(f):
    if not f or "/" not in f:
        return False
    return f.rsplit("/", 1)[0] + "/" in COV_DIRS

RUNTIME_GATE = [
    (lambda f, fn: "nfs4layouts" in (f or "") or fn.startswith(("nfsd4_layout", "nfsd4_getdevice")),
     "export pnfs (ex_layout_types!=0)"),
    (lambda f, fn: "xprtrdma" in (f or "") or "svc_rdma" in fn, "nfs.conf rdma=y"),
    (lambda f, fn: "auth_gss" in (f or "") or fn.startswith(("gss_", "svcauth_gss")),
     "auth_rpcgss module loaded (not loaded by default)"),
    (lambda f, fn: (f or "").startswith("net/tls/"), "the tls module is not loaded (tlshd is needed)"),
    (lambda f, fn: (f or "").startswith("net/handshake/") or "tls" in fn.lower(),
     "tlshd running (not installed by default)"),
    (lambda f, fn: (f or "") in ("fs/nfsd/nfsproc.c", "fs/nfsd/nfsxdr.c",
                                 "fs/nfsd/nfs2acl.c"),
     "CONFIG_NFSD_V2=y (not set in any of this profile's three)"),
    (lambda f, fn: (f or "").startswith(("net/ipv4/netfilter/",
                                         "net/ipv6/netfilter/")),
     "a netfilter table module loaded (CONFIG_IP_NF_IPTABLES=m · "
     "CONFIG_IP6_NF_IPTABLES=m, not loaded in this profile)"),
    (lambda f, fn: (f or "").startswith("net/ipv6/ila/"),
     "the ila module loaded (CONFIG_IPV6_ILA=m, not loaded in this profile)"),
]

GATED_SUBSYS = scopelib.gated_prefixes(PREP)


def gated(f):
    return (f or "").startswith(GATED_SUBSYS)


def subsys_of(f):
    hit = [s for s in SCOPE if (f or "").startswith(s)]
    return max(hit, key=len).rstrip("/") if hit else None


SET_LADDER = [
    (("PA-T", "PA-6T"), "transport_preauth",
     "net/sunrpc/svcsock.c - connection setup and record-marker handling. PA-T sends no "
     "valid RPC message (connect-close, marker-zero, marker-huge and so on). The code "
     "reached here is **before** RPC dispatch, so it has nothing to do with G1 either way"),
    (("PA-UDP", "PA-6UDP"), "udp_preauth",
     "fs/lockd/svc.c opens a UDP socket (measured). A datagram from an unmapped peer "
     "goes through svc_udp_recvfrom - not even a connection is needed"),
    (("PA-H", "PA-6H"), "rpc_header_preauth",
     "net/sunrpc/svc.c svc_process_common - decoding xid, direction, rpcvers, prog and vers, "
     "then looking the program up. This stretch ends **before** svc_authenticate"),
    (("PA-C", "PA-6C"), "authflavor_preauth",
     "net/sunrpc/svcauth.c svc_authenticate -> flavour dispatch. The code that "
     "**interprets** a credential runs before that credential is refused"),
    (("PA-N", "PA-6N"), "null_proc",
     "fs/nfsd/nfssvc.c nfsd_dispatch / fs/lockd/svc.c:519 lockd_authenticate — "
     "proc 0 dispatches as far as pc_func with no client mapping. **Only functions a weaker "
     "set cannot reach** are attributed here"),
    (("PA-M",), "mapping_reject",
     "the code that runs up to svc_set_client refusing - the path of the gate **itself**. Not a "
     "bypass: it records that the gate does run this far"),
    (("PA-CB",), "lockd_is_callback",
     "fs/lockd/svc.c:500 is_callback and :519,521 lockd_authenticate return SVC_OK "
     "without svc_set_client. Measured in clean-PA-CB: GRANTED(5) ran as far as "
     "pc_func with accepted:SUCCESS"),
]
BYPASS_BY_SUBSYS = [
    ("net/handshake/", "starttls",
     "net/sunrpc/svcauth_unix.c:1149 sets XPT_HANDSHAKE inside P4 and enqueues - "
     "an unmapped peer opens the kernel TLS handshake path"),
]
BYPASS_AMBIGUOUS = {
    "net/sunrpc/auth_gss/": "gss_complete|gss_denied_swallow - both mechanisms are reached by the same "
                            "probe set (PA-C), so set-level coverage cannot separate them",
}
BYPASS_UNPRODUCIBLE = {
    "gss_complete": "the same set as PA-C, so it cannot be separated from gss_denied_swallow - "
                    "it only gets the BYPASS_AMBIGUOUS tag. Separating them needs the probe split "
                    "into SVC_COMPLETE and SVC_DENIED",
    "gss_denied_swallow": "the same reason as above",
    "unknown_prog": "PROG_UNAVAIL is **after** the gate (svc.c:1494), so the kernel code "
                    "only takes the `progp == NULL` branch. That branch has no function of its own, "
                    "so gcov cannot pin the set down",
}
BYPASS_ZERO_MEASURED = {
    "mapping_reject": "measurement found **no** function that only PA-M reaches. The code that runs "
                      "until svc_set_client refuses a normal request is all reachable by the weaker "
                      "sets (PA-T, PA-H, PA-C, PA-N), so by the ladder rule the weaker "
                      "set is the mechanism. That is: no code unique to the 'mapping refused' path "
                      "was observed in this profile - a disproof is a result too",
    "starttls": "**it went out of scope, so it has no attributed rows**. starttls is "
                "a mechanism that attaches only to functions in `net/handshake`, and that directory "
                "left the S0 scope (it stays only as a boundary node). The implementation still "
                "produces the mechanism, so it is kept here rather than deleted - widen the scope and the rows come back.",
}


def bypass_of(f, fn, sets):
    for pre, val, _why in BYPASS_BY_SUBSYS:
        if f.startswith(pre):
            return val
    if any(f.startswith(k) for k in BYPASS_AMBIGUOUS):
        return None
    for names, val, _why in SET_LADDER:
        if sets.intersection(names):
            return val
    return None


BYPASS_ENUM = (
    "transport_preauth", "udp_preauth", "rpc_header_preauth", "authflavor_preauth",
    "null_proc", "mapping_reject", "lockd_is_callback", "starttls",
    "gss_complete", "gss_denied_swallow", "unknown_prog",
)
_emit = {v for _ns, v, _w in SET_LADDER} | {v for _p, v, _w in BYPASS_BY_SUBSYS}
_x = [v for ns, v, _w in SET_LADDER if not ns]
if _x:
    sys.exit(f"a ladder rung has no set name: {_x}")
_x = sorted(V6_SETS - {n for ns, _v, _w in SET_LADDER for n in ns}
            - {l.replace("clean-", "") for l in PRE + POST})
if _x:
    sys.exit(f"a set is in V6_SETS but in none of PRE, POST or the ladder: {_x}")
_x = sorted(_emit - set(BYPASS_ENUM))
if _x:
    sys.exit(f"bypass_of can produce a value outside the enum: {_x} - the declaration "
             "and the implementation disagree. Fix one of them")
_x = sorted(set(BYPASS_ENUM) - _emit - set(BYPASS_UNPRODUCIBLE))
if _x:
    sys.exit(f"a value only the enum has, which the implementation cannot produce and which has no reason: {_x} - "
             "give it a reason in BYPASS_UNPRODUCIBLE or take it out of the enum")
_x = sorted(set(BYPASS_ZERO_MEASURED) & set(BYPASS_UNPRODUCIBLE))
if _x:
    sys.exit(f"the same value is in both 'the implementation cannot produce it' and 'measured zero rows': {_x} - those are "
             "two different facts. Pick one")
_x = sorted(set(BYPASS_ZERO_MEASURED) - _emit)
if _x:
    sys.exit(f"a value the implementation cannot produce was written as 'measured zero rows': {_x} - "
             "it belongs in BYPASS_UNPRODUCIBLE")


SRC_GATE = [
    (lambda f, fn: fn in ("nlmsvc_proc_sm_notify", "nlm4svc_proc_sm_notify"),
     "loopback + privileged source port "
     "(fs/lockd/lockd.h:404 nlm_privileged_requester -> :368 "
     "__nlm_privileged_request4 = port<=1023 AND ipv4_is_loopback). "
     "remotely only the entry is reached and the body does not run - measured in clean-PA-CB as "
     "accepted:SYSTEM_ERR(rpc_system_err). Faking a loopback source is stopped by the IP layer too "
     "(net/ipv4/route.c:2245 SKB_DROP_REASON_IP_LOCALNET, route_localnet=0)"),
]


def src_gate_of(f, fn):
    for pred, g in SRC_GATE:
        if pred(f, fn):
            return g
    return None
def runtime_gate_of(f, fn, executed=False):
    if executed:
        return None
    for pred, g in RUNTIME_GATE:
        if pred(f, fn):
            return g
    return None

n = collections.Counter()
BOUND = PREP / "out_of_scope_reach.jsonl.new"
with open(OUT, "w") as fh, open(BOUND, "w") as fb:
    for r in reach:
        fn = r["fn"]
        pre_hits = reached_in(fn, PRE, r["file"])
        post_hits = reached_in(fn, POST, r["file"])
        preu_hits = reached_in(fn, PREU, r["file"])
        in_base = _key(fn, r["file"]) in base

        if pre_hits:
            gate, gate_src = "G0", "measured:" + ",".join(pre_hits)
        elif post_hits:
            gate = "G2" if fn in g2set else "G1"
            gate_src = "measured:" + ",".join(post_hits)
        elif fn in g2set:
            gate, gate_src = "G2", "graph:postgate-dominated"
        else:
            _f = r["file"] or ""
            _hint = stage_for(fn, r["path_id"], r["file"])[3]
            if _f.startswith(("net/ipv4/", "net/ipv6/", "net/core/", "net/netfilter/",
                              "net/tls/", "net/handshake/", "net/xfrm/")):
                gate, gate_src = "G0", "structure:receive-path-before-mapping"
            elif _hint in ("P1", "P2"):
                gate, gate_src = "G0", "structure:transport-stage-before-mapping"
            else:
                gate, gate_src = None, "unknown:reachable-not-measured"
        n[gate] += 1

        bypass = None
        f = r["file"] or ""
        if gate == "G0" and pre_hits:
            bypass = bypass_of(f, fn, {p.replace("clean-", "") for p in pre_hits})
            n["bypass"] += 1 if bypass else 0
            n["bypass_unlabeled"] += 0 if bypass else 1

        e3 = ("confirmed" if (pre_hits or post_hits or preu_hits)
              else ("background" if in_base else "unconfirmed"))
        n[e3] += 1

        u = None
        if e3 == "unconfirmed":
            f = r["file"]
            rg = runtime_gate_of(r["file"], fn)
            if fn in off_fns or rg:
                u = "U4"
            elif fn in alloc_fail_fns:
                u = "U2"
            elif fn in async_fns:
                u = "U3"
            else:
                u = "U1"
            n["u_" + u] += 1

        st_one, st_all, st_src, st_hint, st_from, st_depth = stage_for(fn, r["path_id"], r["file"])
        row = {
            "fn": fn, "file": r["file"], "line": r["line"],
            "gate": gate, "gate_src": gate_src,
            "phase": {"G0": "pre", "G1": "post", "G2": "post"}.get(gate),
            "stage": st_one, "stages": st_all, "stage_src": st_src,
            "stage_hint": st_hint, "stage_hint_from": st_from,
            "stage_hint_depth": st_depth,
            "bypass": bypass,
            "prog": r.get("prog", []), "prog_src": "roots" if r.get("prog") else None,
            "ops": r.get("ops", []),
            **({"ops_more": r["ops_more"]} if r.get("ops_more") else {}),
            "roots": r["roots"][:4],
            **({"roots_more": max(0, len(r["roots"]) - 4) + (r.get("roots_more") or 0)}
               if (len(r["roots"]) > 4 or r.get("roots_more")) else {}),
            "min_depth": r["min_depth"],
            "reach": r["weakest_edge"], "path_id": r["path_id"],
            "e3": e3, "u": u,
            "postgate_in": pg_in.get(fn, 0),
            "cov": cov_of(fn, r["file"]),
            "cov_attempted": cov_attempted(r["file"]),
            "runtime_gate": runtime_gate_of(r["file"], fn, e3 == "confirmed"),
            "subsys": subsys_of(r["file"]),
            "src_gate": src_gate_of(r["file"], fn),
            "probe_id": [p.replace("clean-", "")
                         for p in (pre_hits + post_hits + preu_hits)],
            "roots_more": r.get("roots_more", 0),
            "entry": bool(entry_fn.get(fn)),
            "tags": [t for t in (
                ("background" if in_base else None),
                ("both" if ((pre_hits or preu_hits) and post_hits) else None),
                ("unpriv-ok" if preu_hits else None),
                ("ipv6-ok" if (V6_SETS & {p.replace("clean-", "")
                                          for p in (pre_hits + post_hits + preu_hits)})
                 else None),
                ("boundary" if any(fn in v for v in bykind.values()) else None),
                ("via-generic" if r.get("via_generic") else None),
                ("local-procfs" if (r["file"] or "") == "fs/nfsd/nfsctl.c" else None),
                ("backchannel" if (not r.get("prog") and
                                   (r["file"] or "").startswith("fs/nfsd/nfs4callback"))
                 else None),
                ("g0-unattributed" if (gate == "G0" and not bypass and
                                       gated(r["file"]) and
                                       (r["file"] or "") != "fs/nfsd/nfsctl.c")
                 else None),
                ("bypass-ambiguous" if (gate == "G0" and not bypass and
                                        any((r["file"] or "").startswith(k)
                                            for k in BYPASS_AMBIGUOUS))
                 else None),
            ) if t],
        }
        (fh if in_scope(r["file"]) else fb).write(json.dumps(row, ensure_ascii=False) + "\n")
        n["in_scope" if in_scope(r["file"]) else "out_scope"] += 1
        if in_scope(r["file"]):
            n["s" + (gate or "unknown")] += 1
            if not cov_attempted(r["file"]):
                n["cov_unattempted"] += 1

print(f"\nsurface.jsonl: {n['in_scope']} rows  ({n['out_scope']} out of scope -> out_of_scope_reach.jsonl)")
print(f"  gates (in scope)  G0 {n['sG0']}  G1 {n['sG1']}  G2 {n['sG2']}  "
      f"unknown {n['sunknown']}   "
      f"(of G0, bypass {n['bypass']}, mechanism unidentified {n['bypass_unlabeled']})")
print(f"  gates (all)       G0 {n['G0']}  G1 {n['G1']}  G2 {n['G2']}  unknown {n[None]}")
print(f"  E3      confirmed {n['confirmed']}  background {n['background']}  unconfirmed {n['unconfirmed']}")
print(f"  U class   U1 {n['u_U1']}  U2 {n['u_U2']}  U3 {n['u_U3']}  U4 {n['u_U4']}  (a tag only - nothing leaves the surface)")
print(f"  gcov collection {len(COV_DIRS)} directories "
      f"(cannot measure {len(COV_NO_GCNO)}) - {n['cov_unattempted']} rows of the map not measured")


in_reach = {r["fn"] for r in reach}
in_reach_pair = {(r["fn"], r["file"]) for r in reach}
missing = collections.Counter()
_by_name_only = 0
for lbl in PRE + POST:
    for fn, src in sets[lbl]:
        if src is None:
            continue
        if (fn, src) not in in_reach_pair and (fn, src) not in base:
            missing[(fn, src)] += 1
            if fn in in_reach:
                _by_name_only += 1
notbuilt = sorted({r["fn"] for r in entry if r.get("supported") is not False and r.get("verified") is not False}
                  - in_reach - {f for f, _s in missing})
with open(OUT, "a") as fh:
    for fn in notbuilt:
        src = [r for r in entry if r["fn"] == fn and r.get("verified") is not False][0]
        fh.write(json.dumps({
            "fn": fn, "file": src["file"], "line": [src["line"], src["line"]],
            "gate": None, "gate_src": "not-built",
            "phase": None, "stage": None, "bypass": None,
            "subsys": subsys_of(src["file"]), "src_gate": src_gate_of(src["file"], fn),
            "prog": [], "prog_src": None, "ops": [], "roots": [], "min_depth": None,
            "reach": "not-built", "path_id": None, "stages": [], "stage_src": None,
            "stage_hint": None, "stage_hint_from": None, "stage_hint_depth": None,
            "cov": None, "cov_attempted": False,
            "runtime_gate": "CONFIG (not built in this profile)",
            "postgate_in": 0,
            "e3": "unconfirmed", "u": "U4", "probe_id": [], "roots_more": 0,
            "entry": True, "tags": ["profile-dep", "not-in-db"],
        }, ensure_ascii=False) + "\n")
print(f"\n[record] in an entry table but not built in this profile = {len(notbuilt)} functions -> kept in the map as U4")
fn_def = {}
_qf = OUT_Q / "q_fns.csv"
if not _qf.is_file():
    sys.exit(f"{_qf} is missing - without it every measured-only row loses its location.\n"
             f"  bash bin/10_evidence.sh restore")
if True:
    import csv as _csv3
    with open(_qf, newline="") as _f:
        for _r in _csv3.DictReader(_f):
            _file = _r.get("file") or ""
            try:
                _s, _e = int(_r.get("s") or 0), int(_r.get("e") or 0)
            except ValueError:
                _s = _e = 0
            if _s:
                fn_def.setdefault((_r.get("name"), _file), (_file, [_s, _e or _s]))

def mo_line(fn, src):
    d = fn_def.get((fn, src))
    return d[1] if d else None

print(f"\n[check] ran in E3 and not reached in E2 = {len(missing)} (function, file) pairs")
if _by_name_only:
    print(f"  of those, {_by_name_only} have **the same name in a different file** reached - "
          f"that is what deciding by name alone used to miss")
missing = {k: c for k, c in missing.items() if not k[0].startswith("_Z")}
n_mo_in = n_mo_out = 0
with open(OUT, "a") as fh, open(BOUND, "a") as fb:
    for (fn, _src) in sorted(missing):
        pre_hits = reached_in(fn, PRE, _src)
        post_hits = reached_in(fn, POST, _src)
        preu_hits = reached_in(fn, PREU, _src)
        gate = "G0" if pre_hits else ("G2" if fn in g2set else "G1")
        _f, _ln = _src, mo_line(fn, _src)
        _pg, _pgs = [], None
        if _f:
            if _f.startswith("fs/nfsd/nfs4") or _f.startswith("fs/nfsd/nfs4callback"):
                _pg, _pgs = ["nfs4.0", "nfs4.1", "nfs4.2"], "file:fs/nfsd/nfs4*"
            elif _f.startswith("fs/nfsd/nfs3") or _f.startswith("fs/nfsd/nfsacl"):
                _pg, _pgs = ["nfs3"], "file:fs/nfsd/nfs3*"
            elif _f.startswith("fs/lockd/"):
                _pg, _pgs = ["nlm1", "nlm3", "nlm4"], "file:fs/lockd"
            elif _f.startswith("fs/nfsd/"):
                _pg, _pgs = ["nfs3", "nfs4.0", "nfs4.1", "nfs4.2"], "file:fs/nfsd (version unknown)"
        _in = in_scope(_f)
        n_mo_in += 1 if _in else 0
        n_mo_out += 0 if _in else 1
        (fh if _in else fb).write(json.dumps({
            "fn": fn, "file": _f, "line": _ln,
            "gate": gate,
            "gate_src": "measured:" + ",".join(pre_hits or post_hits),
            "phase": {"G0": "pre", "G1": "post", "G2": "post"}.get(gate),
            "stage": None, "stages": [], "stage_src": None,
            "stage_hint": None, "stage_hint_from": None, "stage_hint_depth": None,
            "bypass": (bypass_of(_f or "", fn,
                                 {x.replace("clean-", "") for x in pre_hits})
                       if gate == "G0" and pre_hits else None),
            "subsys": subsys_of(_f), "src_gate": src_gate_of(_f, fn),
            "prog": _pg, "prog_src": _pgs, "ops": [], "roots": [], "min_depth": None,
            "reach": "measured-only", "path_id": None,
            "e3": "confirmed", "u": None,
            "cov": cov_of(fn, _f), "cov_attempted": cov_attempted(_f),
            "runtime_gate": None,
            "postgate_in": pg_in.get(fn, 0),
            "roots_more": 0,
            "probe_id": [x.replace("clean-", "")
                         for x in (pre_hits + post_hits + preu_hits)],
            "entry": bool(entry_fn.get(fn)),
            "tags": ["e2-missing-edge", "async"]
                    + (["both"] if ((pre_hits or preu_hits) and post_hits) else [])
                    + (["unpriv-ok"] if (fn, None) in excess.get("PA-U", {}) else [])
                    + (["ipv6-ok"] if (V6_SETS & {x.replace("clean-", "")
                                                  for x in (pre_hits + post_hits + preu_hits)})
                       else [])
                    + (["local-procfs"] if (_f or "") == "fs/nfsd/nfsctl.c" else [])
                    + (["g0-unattributed"] if (gate == "G0" and
                       not (bypass_of(_f or "", fn,
                                      {x.replace("clean-", "") for x in pre_hits})
                            if pre_hits else None) and
                       gated(_f) and
                       (_f or "") != "fs/nfsd/nfsctl.c") else [])
                    + (["bypass-ambiguous"] if (gate == "G0" and
                       any((_f or "").startswith(k) for k in BYPASS_AMBIGUOUS))
                       else []),
        }, ensure_ascii=False) + "\n")
print(f"  -> measured-only {len(missing)} rows (what the static graph missed, mostly via a workqueue or timer)"
      f" - map {n_mo_in}, out of scope {n_mo_out}")
for (fn, _s), c in sorted(missing.items(), key=lambda x: -x[1])[:10]:
    print(f"    {fn}  {_s}  ({c} sets)")

MET.write_text(json.dumps({
    "_why": "the measurement hygiene of the G0 measurement: whether the two-repeat intersection, the "
            "baseline max union and the calls-per-second normalisation were applied. verify.py checks it",
    "baselines": _bases,
    "repeats": {l: reps[l] for l in ALL_SETS},
    "durations": _durations,
    "base_fit": {
        "idle_window_seconds": _base_ts,
        "idle_points": len(_base_pts),
        "keys": len(base_fit),
        "_why": "the background is modelled as `calls = a + b·t` - a is the **fixed cost per window** (the gcov "
                "reset, the ssh session for collecting and so on) and b is the per-second rate. Dividing by "
                "seconds alone made a call that is fixed per window look several times larger in a short "
                "set, and that became 'the set caused it'. The raw call counts and window "
                "lengths are what they were; what changed is how they are read.",
        "example_fixed_cost": {
            k[0]: {"a": round(v[0], 2), "b": round(v[1], 4)}
            for k, v in sorted(base_fit.items(), key=lambda kv: str(kv[0]))
            if k[1] is None and k[0] in ("tcp_v4_rcv", "svc_tcp_recvfrom",
                                         "udp_rcv", "tcp_sendmsg")},
    },
    "single_repeat": _single,
    "unnormalized": sorted(set(_unnormalized)),
    "key": "(function name, full path relative to the source tree)",
    "scope_interpretation": "recursive (bin/scopelib.py is the single source)",
    "cov_dirs": len(COV_DIRS),
    "cov_dirs_no_gcno": sorted(COV_NO_GCNO),
    "rows_cov_unattempted": n["cov_unattempted"],
    "ql_extract": _ql_extract(),
}, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")

print(f"\nwritten to the temporary artefacts - **nothing in place is overwritten before verification**:")
print(f"  {OUT.name} · {BOUND.name} · {MET.name}")
print(f"  next: bin/06_verify.sh --promote   (on success it moves to {OUT_FINAL.name})")
