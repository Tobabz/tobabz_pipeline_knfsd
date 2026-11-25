#!/usr/bin/env python3
import json
import pathlib
import re
import sys

RULES = []


FUNC_RULES = []


DISABLED_PROGS = ("nfs2", "nfsacl2", "nfs_acl2")

FACILITY_RULES = [
    ("needs_ktls",
     r"\bkTLS\b|RPC-with-TLS|xprtsec|tlshd|TLS (?:record|handshake|receive)|"
     r"encrypted .{0,20}RPC",
     "RPC-with-TLS (RFC 9289) has to be on to reach it. The lab's `/etc/exports` does not "
     "write `xprtsec=`, so it is at the default `none`, and nothing installs or configures the "
     "handshake daemon (tlshd) - the server never gets into a kTLS receive state. "
     "**This is not taking it out of the S0 scope** (net/tls is in the S0 scope - see scope.json) - "
     "it means that path does not run in this lab"),
    ("needs_cluster_fs",
     r"\bGFS2\b|\bDLM\b|OCFS2|dlm_posix|asynchronous POSIX locking|"
     r"FILE_LOCK_DEFERRED",
     "a cluster filesystem (GFS2/OCFS2 + DLM) has to be exported to reach it - the asynchronous "
     "POSIX lock path (FILE_LOCK_DEFERRED) does not arise on a local ext4. The lab "
     "exports `/srv/nfs` on the root ext4 and has no cluster stack"),
    ("needs_overlay_export",
     r"OverlayFS|overlayfs|subtree.?check|NFSEXP_NOSUBTREECHECK",
     "the export has to be OverlayFS, or `subtree_check` has to be on, to reach it. The lab's "
     "`/etc/exports` has `no_subtree_check` and `/srv/nfs` is an ordinary directory"),
    ("needs_sysctl",
     r"flowlabel_reflect|flow-?label reflection|net\.ipv[46]\.[a-z_.]+ "
     r"(?:is |was )?(?:enabled|set)",
     "a non-default sysctl has to be on to reach it. The lab changes not one "
     "sysctl (there is no sysctl setting in the cloud-init)"),
    ("needs_reexport",
     r"\bpNFS\b|metadata server|re-?export|layout.{0,30}server",
     "the server has to be **a client of another server** to reach it (a re-export of a mounted "
     "pNFS metadata server). The lab's server mounts nothing - and the attacker would have to "
     "play the upstream server, which does not match our role (the client)"),
    ("needs_local_sniffer",
     r"AF_PACKET|packet socket|tcpdump|raw IPPROTO|raw socket listener",
     "a separate process running inside the server (an AF_PACKET tap or a raw socket) has to "
     "receive the packets too. The default profile has no service that opens such a socket"),
]


FACTS = pathlib.Path(__file__).resolve().parents[2]     / "0_Pipeline_Preparation/evidence/profile_facts.json"
_FACTS = {}


def lab_facts():
    if not _FACTS:
        try:
            _FACTS["d"] = json.loads(FACTS.read_text())
        except Exception:
            _FACTS["d"] = None
    return _FACTS.get("d") or {}


def facility_hit(rec):
    import re as _re
    h = rec.get("hypothesis") or {}
    fx = (lab_facts().get("facts") or {})
    for pc in h.get("preconditions") or []:
        txt = f"{pc.get('what') or ''} {pc.get('why') or ''}"
        for kind, pat, why in FACILITY_RULES:
            m = _re.search(pat, txt, _re.I)
            if not m:
                continue
            ev = [f"precondition: …{txt[max(0, m.start() - 40):m.end() + 40]}…"]
            f = fx.get(kind) or {}
            if f.get("absent") is True:
                return {"kind": kind, "why": why, "evidence": ev,
                        "fact": {"how": f.get("how"), "out": f.get("out"),
                                 "measured": lab_facts().get("measured")}}
            return {"kind": kind, "needs_check": True,
                    "why": why + " - **but it was not confirmed by measurement**: "
                    + ("`evidence/profile_facts.json` is missing "
                       "(run `probes/profile_facts.sh`)" if not fx
                       else f"the key of that facility (`{kind}`) was not measured" if not f
                       else f"measured, it **cannot be said to be absent** - {str(f.get('out'))[:200]}"),
                    "evidence": ev,
                    "fact": {"how": f.get("how"), "out": f.get("out"),
                             "measured": lab_facts().get("measured")} if f else None}
    return None


SERVE_PROC = re.compile(r"\b(?:repl(?:y|ies)|response|callback)\b", re.I)
SERVE_PATH = re.compile(r"xdr_dec_|\bnlmclnt_|\bnfs4?_callback_|"
                        r"\bnfs_callback_|callback_[a-z0-9]*xdr", re.I)
SERVE_WHAT = re.compile(r"^\s*(?:return|reply|respond)\b|"
                        r"\b(?:send|return)\s+(?:an?\s+\S+\s+)?"
                        r"(?:repl(?:y|ies)|response)\b", re.I)


def client_role_hit(rec):
    trig = (rec.get("hypothesis") or {}).get("trigger") or []
    serve, drive = [], []
    for st in trig:
        if str(st.get("how") or "") != "rpc":
            continue
        ev = []
        if SERVE_PROC.search(str(st.get("proc") or "")):
            ev.append(f"proc: {str(st.get('proc'))[:60]}")
        if SERVE_PATH.search(str(st.get("path") or "")):
            ev.append(f"path: {str(st.get('path'))[:80]}")
        if SERVE_WHAT.search(str(st.get("what") or "")):
            ev.append(f"what: {str(st.get('what'))[:80]}")
        (serve if ev else drive).append(ev)
    if not serve or drive:
        return None
    return {"kind": "client_side_role",
            "why": "**the attacker's role is the server** - this candidate is reached only if we "
                   "return a response or a callback. Then the side under attack is the NFS **client** "
                   "kernel, which is outside the target profile this lab declares "
                   "(our target is the knfsd server). There is not one step that drives the server, "
                   "so there is no request for a harness to send - it is not a failure but outside the "
                   "profile. **It is not told by file path**: the client code the server uses when it "
                   "sends a callback (the GRANTED encoder in fs/lockd/clnt4xdr.c) is "
                   "a server attack surface and inside the profile",
            "evidence": [x for ev in serve for x in ev]}


def _funcs(rec):
    h = rec.get("hypothesis") or {}
    f = rec.get("fact") or {}
    out = [(h.get("location") or {}).get("fn"),
           (f.get("unit") or {}).get("fn"),
           (f.get("unit_fallback") or {}).get("fn")]
    for st in h.get("trigger") or []:
        for seg in str(st.get("path") or "").split("->"):
            name = seg.strip().split("(")[0].split("[")[0].strip()
            name = name.split()[0] if name else ""
            if name:
                out.append(name)
    return [x for x in out if x]


def funcs_hit(funcs):
    for kind, why, pats in FUNC_RULES:
        ev = sorted({f for f in funcs
                     for q in pats if re.search(q, str(f))})
        if ev:
            return {"kind": kind, "why": why, "evidence": ["fn: " + f for f in ev]}
    return None


def version_hit(rec):
    progs = {str(st.get("prog") or "").strip().lower()
             for st in ((rec.get("hypothesis") or {}).get("trigger") or [])}
    progs = {x for x in progs if x}
    if progs and progs <= set(DISABLED_PROGS):
        return {"kind": "disabled_version",
                "why": "this kernel does not service that RPC version - the .config of the gcov "
                       "build has `# CONFIG_NFSD_V2 is not set` and "
                       "NFSACL only has v3 (CONFIG_NFSD_V3_ACL=y). The lab's "
                       "/etc/nfs.conf has every vers line commented out, so the compiled-in default "
                       "is used (the basis of the profile's declared nfs_versions). Even building a harness "
                       "and sending it, the server does not register that program",
                "evidence": ["prog: " + x for x in sorted(progs)]}
    return None


def _prose(rec):
    h = rec.get("hypothesis") or {}
    out = [str(h.get("preconditions") or "")]
    for s in h.get("trigger") or []:
        out.append(str(s.get("what") or ""))
        out.append(str(s.get("path") or ""))
    return " ".join(out).lower()


def _files(rec):
    h = rec.get("hypothesis") or {}
    f = rec.get("fact") or {}
    out = [(h.get("location") or {}).get("file"),
           (f.get("unit") or {}).get("file"),
           (f.get("unit_fallback") or {}).get("file"),
           (f.get("location_out_of_map") or {}).get("file")]
    return [x for x in out if x]


def files_hit(files):
    for kind, why, pre, _words in RULES:
        ev = sorted({f for f in files if any(str(f).startswith(p) for p in pre)})
        if ev:
            return {"kind": kind, "why": why, "evidence": ["file: " + f for f in ev]}
    return None


def classify(rec, funcs=(), needs_check_dir=None):
    hit = files_hit(_files(rec))
    if hit:
        return hit
    hit = funcs_hit(list(funcs) + _funcs(rec))
    if hit:
        return hit
    hit = version_hit(rec) or client_role_hit(rec) or facility_hit(rec)
    if hit and hit.get("needs_check"):
        if needs_check_dir:
            record(needs_check_dir, rec.get("cand_id") or "?", rec, hit,
                   "needs_check")
        return None
    if hit:
        return hit
    txt = _prose(rec)
    for kind, why, _pre, words in RULES:
        ev = [w for w in words if re.search(w, txt)]
        if len(ev) >= 2:
            return {"kind": kind, "why": why,
                    "evidence": ["prose: " + w for w in ev]}
    return None


def record(root, cid, rec, hit, stage):
    import datetime
    d = pathlib.Path(root)
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{cid}.json").write_text(json.dumps(
        {"cand_id": cid, "stage": stage, "kind": hit["kind"], "why": hit["why"],
         "evidence": hit["evidence"],
         "fact": hit.get("fact"),
         "needs_check": bool(hit.get("needs_check")),
         "class": (rec.get("hypothesis") or {}).get("class"),
         "location": (rec.get("hypothesis") or {}).get("location"),
         "at": datetime.datetime.now().astimezone().isoformat(),
         "_why": "**it is not a failure.** It is not counted as a DISCARD, a harness-language drop or "
                 "a measure_failed. It is material for a round that "
                 "changes the profile to pick up"},
        ensure_ascii=False, indent=1) + "\n")
    return d / f"{cid}.json"


def main(argv):
    if len(argv) > 4 and argv[1] == "--static":
        cid, outdir, for_s2 = argv[2], argv[3], argv[4]
        hp = argv[5] if len(argv) > 5 else None
        rec = None
        for l in pathlib.Path(for_s2).read_text().splitlines():
            if l.strip() and f'"{cid}"' in l:
                r = json.loads(l)
                if r.get("cand_id") == cid:
                    rec = r
                    break
        funcs = []
        if hp and pathlib.Path(hp).is_file():
            h = json.loads(pathlib.Path(hp).read_text())
            funcs = [t.get("fn") for t in h.get("reach_targets") or [] if t.get("fn")]
            if rec is None:
                rec = {"hypothesis": {"class": h.get("class"),
                                      "location": h.get("target")}}
        if rec is None:
            return 1
        hit = classify(rec, funcs, needs_check_dir=pathlib.Path(outdir) / "needs_check")
        if not hit:
            return 1
        print(record(outdir, cid, rec, hit, "s3-static"))
        return 0
    if len(argv) > 2 and argv[1] == "--measure":
        cid, hp, outdir, files = argv[2], argv[3], argv[4], argv[5:]
        h0 = json.loads(pathlib.Path(hp).read_text())
        hit = files_hit(files) or funcs_hit(
            [t.get("fn") for t in h0.get("reach_targets") or [] if t.get("fn")])
        if not hit:
            return 1
        h = json.loads(pathlib.Path(hp).read_text())
        rec = {"hypothesis": {"class": h.get("class"), "location": h.get("target")}}
        hit["why"] += (" - gcov did not find one .gcda in those files "
                       "(the modules did not come up)")
        print(record(outdir, cid, rec, hit, "s3"))
        return 0
    if len(argv) < 2:
        sys.exit("usage: off_profile.py FOR_S2.jsonl [--list]")
    rows = [json.loads(l) for l in pathlib.Path(argv[1]).read_text().splitlines()
            if l.strip()]
    hits = [(r, classify(r)) for r in rows]
    hits = [(r, h) for r, h in hits if h]
    import collections
    c = collections.Counter(h["kind"] for _r, h in hits)
    print(f"{len(hits)} of the {len(rows)} inputs are outside the target profile {dict(c)}")
    if "--list" in argv:
        for r, h in hits:
            loc = (r.get("hypothesis") or {}).get("location") or {}
            print(f"  {r['cand_id']}  {h['kind']:20s} {loc.get('file')}:{loc.get('line')}"
                  f"  {h['evidence'][:3]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
