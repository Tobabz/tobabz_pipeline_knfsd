#!/usr/bin/env python3
"""**A kind-by-kind refusal reason is required for "there is no oracle"**.

So two things are done:

  (1) one line per kind (sanitizer · leak) is taken in
     `oracle.no_oracle_why`. A missing one is a **static refusal** (not a hold) - the feedback asks again.
  (2) if that reason claims **a measured lab fact**, a machine compares it. On a disagreement that fact
     is attached and it asks again. It does not argue with reasoning - it looks at **facts only**.

The facts it compares with (all taken from the lab and the kernel):

  · leak    - `kernels.<kernel>.kmemleak` in `lab.json` (measured in the .config)
  · sanitizer - which sanitizer labs are on this round (`enabled` in lab.json)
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

KINDS = ("sanitizer", "leak")

DENY = re.compile(r"\bno\b|\bnone\b|\bnot\b|n't\b|\bcannot\b|\bwithout\b|\bmissing\b|\bnothing\b|"
                  r"\babsent\b|\blacks?\b|\blacking\b|\bunavailable\b|\bunsupported\b|disabl\w*|\binactive\b|\bunable\b|\bnever\b|\boff\b", re.I)

SAYS = {
    "sanitizer": re.compile(r"(?:KASAN|KCSAN|KMSAN|UBSAN)[^.]{0,30}"
                            r"(?:lab|kernel|build|config|enabled|disabl\w*|absent|off)"
                            r"|(?:lab|kernel|build|config)[^.]{0,30}"
                            r"(?:KASAN|KCSAN|KMSAN|UBSAN)", re.I),
    "leak": re.compile(r"kmemleak[^.]{0,30}(?:off|inactive|disabled|not set|"
                       r"CONFIG|build|config|unsupported|unavailable)|"
                       r"(?:lab|kernel)[^.]{0,20}(?:kmemleak[^.]{0,20}\b(?:no|none|absent|missing)\b|\b(?:no|none|without|lacks?|missing)\b[^.]{0,12}kmemleak)", re.I),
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
           "kmemleak": {k: bool(v.get("kmemleak")) for k, v in ks.items()},}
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


def check(rec, why, T=None, kernel="kasan", fx=None):
    f = fx or facts(kernel)
    out = []

    def deny(k):
        t = str((why or {}).get(k) or "")
        return t if (t and DENY.search(t) and SAYS[k].search(t)) else None

    t = deny("leak")
    if t and f.get("kmemleak", {}).get("kasan"):
        out.append({"kind": "leak", "claim": t[:200],
                    "fact": "the kasan lab has kmemleak **on** (measured in the .config: "
                            "CONFIG_DEBUG_KMEMLEAK=y · AUTO_SCAN=y)",
                    "why": "if it means the lab cannot see it, that is wrong. Judge again by whether the "
                           "object loses its references, and if it still does not work, write **a reason about the object**"})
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
    return out


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("gen")
    ap.add_argument("for_s2")
    ap.add_argument("--kernel", default=os.environ.get("KERNEL", "kasan"))
    a = ap.parse_args(argv[1:])
    g = json.loads(pathlib.Path(a.gen).read_text())
    rec = None
    for l in pathlib.Path(a.for_s2).read_text().splitlines():
        if l.strip() and json.loads(l).get("cand_id") == g.get("cand_id"):
            rec = json.loads(l)
            break
    why = (g.get("oracle") or {}).get("no_oracle_why") or {}
    miss = [k for k in KINDS if not str(why.get(k) or "").strip()]
    print("missing reasons:", miss or "none")
    for c in check(rec, why, kernel=a.kernel):
        print(f"  ✗ {c['kind']}: {c['fact']}")
    return 1 if miss else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
