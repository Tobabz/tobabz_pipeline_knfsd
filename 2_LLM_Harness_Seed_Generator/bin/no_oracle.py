#!/usr/bin/env python3
"""**A kind-by-kind refusal reason is required for "there is no oracle"**.






So two things are done:

  (1) one line per kind (sanitizer · assert · probe · leak · inject) is taken in
     `oracle.no_oracle_why`. A missing one is a **static refusal** (not a hold) - the feedback asks again.
  (2) if that reason claims **a measured lab fact**, a machine compares it. On a disagreement that fact
     is attached and it asks again. It does not argue with reasoning - it looks at **facts only**.

The facts it compares with (all taken from the lab and the kernel):

  · inject  - `evidence/error_inject.<kernel>.txt` (the ALLOW_ERROR_INJECTION list)
  · probe   - the cache names in the lab's `/proc/slabinfo` · whether a tracefs kprobe is possible
  · leak    - `kernels.<kernel>.kmemleak` in `lab.json` (measured in the .config)
  · sanitizer - which sanitizer labs are on this round (`enabled` in lab.json)
  · assert  - **how many fields** that candidate's procedure has in its response (the XDR table)
"""
import json
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PREP = ROOT / "0_Pipeline_Preparation"
sys.path.insert(0, str(HERE))

KINDS = ("sanitizer", "assert", "probe", "leak", "inject")

DENY = re.compile(r"\bno\b|\bnone\b|\bnot\b|n't\b|\bcannot\b|\bwithout\b|\bmissing\b|\bnothing\b|"
                  r"\babsent\b|\blacks?\b|\blacking\b|\bunavailable\b|\bunsupported\b|disabl\w*|\binactive\b|\bunable\b|\bnever\b|\boff\b", re.I)

SAYS = {
    "sanitizer": re.compile(r"(?:KASAN|KCSAN|KMSAN|UBSAN)[^.]{0,30}"
                            r"(?:lab|kernel|build|config|enabled|disabl\w*|absent|off)"
                            r"|(?:lab|kernel|build|config)[^.]{0,30}"
                            r"(?:KASAN|KCSAN|KMSAN|UBSAN)", re.I),
    "assert": re.compile(r"void|result\s*(?:is\s*)?empty|response[^.]{0,10}"
                         r"\b(?:no|none|not one)\b[^.]{0,10}"
                         r"\b(?:field|fields|value|values)\b|\b(?:field|fields)\b[^.]{0,10}\b(?:no|none|not one)\b",
                         re.I),
    "probe": re.compile(r"(?:probe|observation)\s*point[^.]{0,10}\b(?:no|none|absent|missing)\b|\b(?:no|not|cannot|without|lacks?|missing)\b[^.]{0,16}(?:probe|observation)\s*point|"
                        r"(?:kprobe|tracepoint|tracefs)[^.]{0,20}"
                        r"\b(?:no|not|none|cannot|unable|unavailable|missing)\b|\b(?:cannot|can't|unable|no|without|lacks?|missing)\b[^.]{0,24}(?:kprobe|tracepoint|tracefs)|"
                        r"slab[^.]{0,10}cache[^.]{0,14}\b(?:no|none|not|absent|missing)\b",
                        re.I),
    "leak": re.compile(r"kmemleak[^.]{0,30}(?:off|inactive|disabled|not set|"
                       r"CONFIG|build|config|unsupported|unavailable)|"
                       r"(?:lab|kernel)[^.]{0,20}(?:kmemleak[^.]{0,20}\b(?:no|none|absent|missing)\b|\b(?:no|none|without|lacks?|missing)\b[^.]{0,12}kmemleak)", re.I),
    "inject": re.compile(r"injection[^.]{0,10}(?:point|site|place)|failslab|fail_function|"
                         r"ALLOW_ERROR_INJECTION|error_inject", re.I),
}
_ID = re.compile(r"[A-Za-z_][A-Za-z_0-9]{3,}")


def lab():
    try:
        return json.loads((PREP / "lab.json").read_text())
    except Exception:
        return {}


def facts(kernel="kasan"):
    d = lab()
    ks = d.get("kernels") or {}
    out = {"kernel": kernel,
           "sanitizer_labs": sorted(k for k, v in ks.items()
                                    if v.get("enabled", True) and k != "gcov"),
           "kmemleak": {k: bool(v.get("kmemleak")) for k, v in ks.items()},
           "inject_points": None, "inject_surface": None, "slab_caches": None}
    try:
        import inject_oracle as INJECTO
        ij = INJECTO.allow_list(kernel) or []
        out["inject_points"] = len(ij)
        out["inject_surface"] = sorted(
            f for f in ij
            if f.startswith(("nfs", "svc", "rpc", "xdr", "lockd", "nlm", "vfs")))
    except Exception:
        pass
    try:
        import probe_oracle as PROBEO
        out["slab_caches"] = PROBEO.nfs_slab_caches(kernel) or []
    except Exception:
        pass
    return out


def mentioned(rec):
    h = (rec or {}).get("hypothesis") or {}
    txt = [str((h.get("location") or {}).get("fn") or ""),
           str((h.get("decode_site") or {}).get("fn") or ""),
           str(h.get("missing_check") or "")]
    for s in h.get("trigger") or []:
        txt.append(str(s.get("path") or ""))
    out = set()
    for t in txt:
        out |= set(_ID.findall(t))
    return out


def resp_fields(rec, T):
    h = (rec or {}).get("hypothesis") or {}
    n, ex = 0, []
    for s in h.get("trigger") or []:
        if s.get("how") != "rpc":
            continue
        pg, pc = s.get("prog"), s.get("proc")
        if str(pg or "").startswith("nfs4"):
            n += 1
            ex.append(f"resp.ops[{pc}].status")
            continue
        try:
            _p, _v, _nn, _a, res = T.proc(pg, pc)
            ps = sorted({x["path"] for x in T.op_leaves(res) if x.get("path")})
        except Exception:
            continue
        n += len(ps)
        ex += [f"resp.{x}" for x in ps[:3]]
    return n, ex[:6]


def check(rec, why, T=None, kernel="kasan", fx=None):
    f = fx or facts(kernel)
    out = []

    def deny(k):
        t = str((why or {}).get(k) or "")
        return t if (t and DENY.search(t) and SAYS[k].search(t)) else None

    t = deny("inject")
    if t:
        _alloc = re.search(r"kmalloc|kzalloc|kmem_cache_alloc|alloc_|allocation",
                           " ".join([str(((rec or {}).get("hypothesis") or {})
                                         .get("missing_check") or ""),
                                     str(((rec or {}).get("hypothesis") or {})
                                         .get("impact") or ""),
                                     " ".join(str(s_.get("what") or "") for s_ in
                                              (((rec or {}).get("hypothesis") or {})
                                               .get("trigger") or []))]), re.I)
        _caches = f.get("slab_caches") or []
        if _alloc and _caches:
            out.append({"kind": "inject", "claim": t[:200],
                        "fact": "there is no function injection point on our surface (0 measured) - but "
                                "`should_failslab` is there and the lab has "
                                f"{len(_caches)} nfs caches to choose from: "
                                + " · ".join(_caches[:6])
                                + ". The record names an **allocation** on that path",
                        "why": "`inject` can be written as failing the nth allocation of that "
                               "cache with `failslab` (the kasan lab comes up with "
                               "slab_nomerge, so its caches are not merged)"})
    t = deny("leak")
    if t and f.get("kmemleak", {}).get("kasan"):
        out.append({"kind": "leak", "claim": t[:200],
                    "fact": "the kasan lab has kmemleak **on** (measured in the .config: "
                            "CONFIG_DEBUG_KMEMLEAK=y · AUTO_SCAN=y)",
                    "why": "if it means the lab cannot see it, that is wrong. Judge again by whether the "
                           "object loses its references, and if it still does not work, write **a reason about the object**"})
    t = deny("probe")
    if t and f.get("slab_caches"):
        out.append({"kind": "probe", "claim": t[:200],
                    "fact": "the lab has "
                            f"{len(f['slab_caches'])} slab caches that can be read: "
                            + " · ".join(f["slab_caches"][:6])
                            + " · a tracefs kprobe can be used too",
                    "why": "if it means there is no observation point, that is wrong. Judge again by whether the "
                           "object count of a cache or a function argument can be compared with an expected value"})
    t = deny("sanitizer")
    if t:
        named = [k for k in ("kasan", "kcsan", "kmsan")
                 if re.search(k, t, re.I) and k in (f.get("sanitizer_labs") or [])]
        if named:
            out.append({"kind": "sanitizer", "claim": t[:200],
                        "fact": f"the {', '.join(named)} lab is **on** this round "
                                f"(lab.json enabled)",
                        "why": "if it means there is no lab, that is wrong - judge again by whether that "
                               "kernel reports that defect"})
    t = deny("assert")
    if t and T is not None:
        n, ex = resp_fields(rec, T)
        if n:
            out.append({"kind": "assert", "claim": t[:200],
                        "fact": f"this candidate's step has {n} fields in its response: "
                                + " · ".join(ex),
                        "why": "if it means it does not show in the response, write what cannot be told "
                               "with those fields (a 'there is none' with no basis is not "
                               "accepted)"})
    return out


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("gen")
    ap.add_argument("for_s2")
    ap.add_argument("--kernel", default=os.environ.get("KERNEL", "kasan"))
    a = ap.parse_args(argv[1:])
    import seed as S
    T, R = S.load()
    g = json.loads(pathlib.Path(a.gen).read_text())
    rec = None
    for l in pathlib.Path(a.for_s2).read_text().splitlines():
        if l.strip() and json.loads(l).get("cand_id") == g.get("cand_id"):
            rec = json.loads(l)
            break
    why = (g.get("oracle") or {}).get("no_oracle_why") or {}
    miss = [k for k in KINDS if not str(why.get(k) or "").strip()]
    print("missing reasons:", miss or "none")
    for c in check(rec, why, T, a.kernel):
        print(f"  ✗ {c['kind']}: {c['fact']}")
    return 1 if miss else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
