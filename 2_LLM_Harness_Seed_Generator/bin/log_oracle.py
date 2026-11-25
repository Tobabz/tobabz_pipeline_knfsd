#!/usr/bin/env python3
"""**The log oracle** - judges by a kernel log line that fires only under the trigger.






The verdict is made **with the control** - the same rule as assert and probe:
  · it is a report if the line fires under the trigger and **does not fire under the control**.
  · if both fire it is `control_contradicts` (this input is not the cause).
  · if it does not fire under the trigger it is `satisfied` (it did not go through that place, or it is not the condition).

The mask is turned on through **sysctl**, not `rpcdebug` (`sunrpc.nfsd_debug` and so on) -
so the guest does not need nfs-utils' rpcdebug, and rpcdebug itself uses this sysctl.

  log_oracle.py --has <harness>            whether it is kind=log (0 yes)
  log_oracle.py --check <harness>          check the specification (0 pass · 1 refused)
  log_oracle.py --masks <harness>          print the sysctls to turn on
  log_oracle.py --judge <harness> <dmesg>  the verdict as JSON (0 violated · 1 not · 3 cannot be told)
  log_oracle.py --combine <trigger.json> <control.json|none>
"""
import argparse
import json
import pathlib
import re
import sys

MODULES = {
    "nfsd": "sunrpc.nfsd_debug",
    "nfs": "sunrpc.nfs_debug",
    "rpc": "sunrpc.rpc_debug",
    "nlm": "sunrpc.nlm_debug",
}
MAX_LINES = 20000


def spec(h):
    o = (h or {}).get("oracle")
    if isinstance(o, list):
        o = next((x for x in o if (x or {}).get("kind") == "log"), None)
    return o if (o or {}).get("kind") == "log" else None


def load(p):
    return json.loads(pathlib.Path(p).read_text())


def check(o):
    bad = []
    m = str((o or {}).get("match") or "").strip()
    if not m:
        bad.append("a log oracle has to have a `match` - a regex for a log line that fires "
                   "**only on that trigger** (for example: `nfsd: .*GARBAGE_ARGS`)")
    else:
        try:
            re.compile(m)
        except re.error as e:
            bad.append(f"`match` is not a regex: {e}")
        if len(m) < 6:
            bad.append(f"`match` is too short ({m!r}) - it would catch any line")
    mods = [x for x in ((o or {}).get("debug") or []) if str(x).strip()]
    if not mods:
        bad.append("a log oracle has to write the modules to turn on in `debug` "
                   f"(the ones that can be used: {', '.join(sorted(MODULES))})")
    for x in mods:
        if x not in MODULES:
            bad.append(f"the {x!r} of `debug` cannot be turned on "
                       f"(the ones that can be used: {', '.join(sorted(MODULES))})")
    if not str((o or {}).get("control") or "").strip() \
            and not isinstance((o or {}).get("control"), dict):
        bad.append("a log oracle has to have a **control** too - to see whether that line fires "
                   "only because of the trigger, a normal-value variant is needed (`control`)")
    return bad


def judge(o, text):
    pat = re.compile(str(o.get("match")))
    lines = (text or "").splitlines()
    hits = [l[:400] for l in lines if pat.search(l)]
    if len(lines) > MAX_LINES:
        return {"kind": "log", "verdict": "unjudged",
                "why": f"the log is {len(lines)} lines (the limit is {MAX_LINES}) - the mask is "
                       f"too wide for the verdict to be trusted",
                "n_lines": len(lines), "hits": hits[:5]}
    return {"kind": "log",
            "verdict": "violated" if hits else "satisfied",
            "why": (f"that line fired {len(hits)} times" if hits
                    else "that line did not fire"),
            "match": str(o.get("match")), "n_lines": len(lines),
            "hits": hits[:20], "n_hits": len(hits)}


def combine(tr, ct):
    if not tr:
        return {"kind": "log", "verdict": "unjudged", "why": "there is no trigger verdict"}
    if tr.get("verdict") == "unjudged":
        return tr
    if tr.get("verdict") != "violated":
        return {"kind": "log", "verdict": "satisfied",
                "why": tr.get("why"), "trigger": tr}
    if not ct:
        return {"kind": "log", "verdict": "violated",
                "why": "it fired under the trigger but the control could not be run - it is not "
                       "counted as a report", "trigger": tr}
    if ct.get("verdict") == "violated":
        return {"kind": "log", "verdict": "control_contradicts",
                "why": f"that line fired under the control too ({ct.get('n_hits')} times) - this input "
                       f"is not the cause", "trigger": tr, "control": ct}
    return {"kind": "log", "verdict": "reported",
            "why": f"it fired {tr.get('n_hits')} times under the trigger and did not fire under the control",
            "trigger": tr, "control": ct}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--has", metavar="HARNESS")
    ap.add_argument("--check", metavar="HARNESS")
    ap.add_argument("--masks", metavar="HARNESS")
    ap.add_argument("--judge", nargs=2, metavar=("HARNESS", "DMESG"))
    ap.add_argument("--combine", nargs=2, metavar=("TRIGGER", "CONTROL"))
    a = ap.parse_args(argv[1:])
    if a.has:
        return 0 if spec(load(a.has)) else 1
    if a.check:
        o = spec(load(a.check))
        if o is None:
            return 0
        bad = check(o)
        for b in bad:
            print(b)
        return 1 if bad else 0
    if a.masks:
        o = spec(load(a.masks))
        if o is None:
            return 1
        print(" ".join(f"{MODULES[m]}=-1" for m in (o.get("debug") or [])
                       if m in MODULES))
        return 0
    if a.judge:
        o = spec(load(a.judge[0]))
        if o is None:
            print(json.dumps({"kind": "log", "verdict": "unjudged",
                              "why": "it is not a log oracle"}, ensure_ascii=False))
            return 3
        t = pathlib.Path(a.judge[1])
        r = judge(o, t.read_text(errors="replace") if t.is_file() else "")
        print(json.dumps(r, ensure_ascii=False))
        return {"violated": 0, "satisfied": 1}.get(r["verdict"], 3)
    if a.combine:
        def L(p):
            if p in ("none", "-", ""):
                return None
            try:
                return json.loads(pathlib.Path(p).read_text())
            except Exception:
                return None
        r = combine(L(a.combine[0]), L(a.combine[1]))
        print(json.dumps(r, ensure_ascii=False))
        return 0 if r["verdict"] == "reported" else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
