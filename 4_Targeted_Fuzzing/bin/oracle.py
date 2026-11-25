#!/usr/bin/env python3
"""The Q2 verdict - it reads the reports of an instrumented kernel and **tells them into three strands by the S0 scope.**








    target        the function that candidate's oracle names is on the stack
                  -> the fuzzing of that candidate stops. **It goes as far as "a report fired"** -
                    whether it is a vulnerability is assessed by a person (the 4_ README)
    in_scope      a function inside the S0 scope is on the stack but it is not that candidate's target
                  -> **the strand to watch most.** It is a defect in remotely reachable code we woke,
                    and one S1 did not give as a candidate. A person has to look at it
    out_of_scope  there is not one S0-scope function on the stack
                  -> most likely background noise. It is still kept in full
    background    **it was not woken by our input.** Either it was already in the baseline dmesg or,
                  (for a KCSAN race or a WARNING that did not hit the target only) it fired with the same
                  head line under several different candidates -> it is taken out of target. A defect report
                  (KASAN · UBSAN · refcount_t · Oops) **does not become background by frequency.**
                  It is not thrown away and is kept in full

The single source for the scope is **the `fn` of `surface.jsonl`** (`scope.json` gives directories and
dmesg gives function names, so that file is what joins the two). Reading `scope.json` again here would
solve twice what S0 already solved, and the moment the two split could not be verified.
"""
import argparse
import collections
import json
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
S4 = HERE.parent
ROOT = S4.parent
PREP = pathlib.Path(os.environ.get("PREP", ROOT / "0_Pipeline_Preparation"))
S2 = pathlib.Path(os.environ.get("S2", ROOT / "2_LLM_Harness_Seed_Generator"))

HEAD = re.compile(
    r"(?:BUG:\s+(?:KASAN|KCSAN|KFENCE|KMSAN):"
    r"|KASAN:\s*(?:null-ptr-deref|wild-memory-access|vmalloc-out-of-bounds)"
    r"|BUG:\s+(?:unable to handle|kernel NULL pointer|soft lockup|spinlock|"
    r"sleeping function|using .* in preemptible|scheduling while atomic|"
    r"workqueue leaked|bad page state|Bad page|stack guard page)"
    r"|Oops(?::|\s)"
    r"|general protection fault"
    r"|kernel BUG at\s"
    r"|WARNING:\s+(?:CPU|at|possible|suspicious|inconsistent)"
    r"|UBSAN:"
    r"|refcount_t:"
    r"|list_(?:del|add) corruption"
    r"|INFO:\s+(?:task .* blocked|rcu_|trying to register)"
    r"|Unable to handle kernel"
    r"|Kernel panic"
    r"|rcu:\s+INFO:"
    r")")

def head_class(head):
    h = head
    for pat, name in (
        (r"BUG:\s+KASAN:|KASAN:\s*null-ptr-deref|KASAN:\s*wild-memory", "kasan"),
        (r"BUG:\s+KCSAN:", "kcsan"),
        (r"BUG:\s+KFENCE:", "kfence"),
        (r"BUG:\s+KMSAN:", "kmsan"),
        (r"UBSAN:", "ubsan"),
        (r"kernel BUG at", "bug_at"),
        (r"Oops|general protection fault|unable to handle|NULL pointer", "oops"),
        (r"Kernel panic", "panic"),
        (r"refcount_t:", "refcount"),
        (r"list_(?:del|add) corruption", "list_corruption"),
        (r"soft lockup|task .* blocked|rcu_", "hang"),
        (r"WARNING:", "warning"),
    ):
        if re.search(pat, h):
            return name
    return "other"
BG_MIN = int(os.environ.get("BACKGROUND_MIN", "5"))

FREQ_BG_CLASSES = ("kcsan", "warning")

DEFECT_CLASSES = ("kasan", "kmsan", "ubsan", "kfence", "refcount", "oops",
                  "bug_at", "panic", "list_corruption")


def freq_bg_ok(report_class, hit_target):
    if report_class == "kcsan":
        return True
    if report_class == "warning":
        return not hit_target
    return False

_NORM = [
    (re.compile(r"\+0x[0-9a-f]+(?:/0x[0-9a-f]+)?"), ""),
    (re.compile(r"0x[0-9a-f]{3,}"), "0xADDR"),
    (re.compile(r"\b[0-9a-f]{8,}\b"), "HEX"),
    (re.compile(r"\b(CPU|PID|pid|cpu):?\s*#?\d+"), r"\1:N"),
    (re.compile(r"\s+"), " "),
]


def norm_head(h):
    s = strip_ts(str(h or "")).strip()
    for rx, to in _NORM:
        s = rx.sub(to, s)
    return s.strip().lower()


def frequent_heads(out_dir, min_cands=None, classes=FREQ_BG_CLASSES,
                   include_targets=False):
    min_cands = BG_MIN if min_cands is None else min_cands
    seen = collections.defaultdict(set)
    d = pathlib.Path(out_dir)
    for p in sorted(d.glob("fuzz/*.json")):
        if p.name.count(".") != 2:
            continue
        try:
            r = json.loads(p.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        cid = r.get("cand_id") or p.name.split(".")[0]
        ks = ["in_scope_reports", "out_of_scope_reports", "background_reports"]
        if include_targets:
            ks.append("target_reports")
        for k in ks:
            for rep in r.get(k) or []:
                if classes and (rep.get("report_class") or "") not in classes:
                    continue
                seen[norm_head(rep.get("head"))].add(cid)
    return {h: sorted(c) for h, c in seen.items() if len(c) >= min_cands}


RULE = re.compile(r"^(?:\[[^\]]*\]\s*)?={10,}\s*$")
FRAME = re.compile(r"^(?:\[[^\]]*\]\s*)?\??\s*([A-Za-z_][A-Za-z0-9_.]{2,})\+0x[0-9a-f]+")
INLINE = re.compile(r"\bin\s+([A-Za-z_][A-Za-z0-9_.]{2,})(?:\s*/\s*([A-Za-z_][A-Za-z0-9_.]{2,}))?")
NOT_FN = {"range"}
RIP = re.compile(r"^(?:\[[^\]]*\]\s*)?RIP:\s*[0-9a-f]{4}:"
                 r"([A-Za-z_][A-Za-z0-9_.]{2,})\+0x")


def strip_ts(line):
    return re.sub(r"^\[[^\]]*\]\s*", "", line)


SUFFIX = re.compile(r"\.(?:isra|part|constprop|cold|lto_priv|llvm)(?:\.\d+)?$")


def base_fn(name):
    prev = None
    while prev != name:
        prev = name
        name = SUFFIX.sub("", name)
    return name


def in_scope_fns():
    p = PREP / "surface.jsonl"
    if not p.is_file():
        raise SystemExit(f"there is no map: {p} - the scope cannot be judged")
    out = {}
    with p.open() as f:
        for l in f:
            if l.strip():
                r = json.loads(l)
                out.setdefault(r["fn"], r.get("file"))
    return out


def target_fns(oracles, kernel_prefixes):
    out = set()
    for o in oracles or []:
        if (o.get("kind") or "") != "sanitizer":
            continue
        m = o.get("match") or ""
        if kernel_prefixes and not any(m.startswith(p) for p in kernel_prefixes):
            continue
        for g in INLINE.finditer(m):
            out.update(x for x in g.groups() if x)
    return out


def blocks(text):
    lines = text.splitlines()
    heads = [i for i, l in enumerate(lines) if HEAD.search(l)]
    out = []
    for i in heads:
        a = i
        for j in range(i - 1, max(-1, i - 6), -1):
            if RULE.match(lines[j]):
                a = j
                break
        else:
            a = max(0, i - 2)
        b = None
        for j in range(i + 1, min(len(lines), i + 200)):
            if RULE.match(lines[j]):
                b = j
                break
        if b is None:
            b = min(len(lines) - 1, i + 40)
        out.append({"head": strip_ts(lines[i]).strip(),
                    "i": i,
                    "lines": lines[a:b + 1],
                    "text": "\n".join(lines[a:b + 1])})
    return out


def frames(block):
    seen, out, rip = set(), [], []
    for l in block["lines"]:
        m = FRAME.match(l)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            out.append(m.group(1))
            continue
        m = RIP.match(l)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            rip.append(m.group(1))
    for g in INLINE.finditer(block["head"]):
        for x in g.groups():
            if x and x not in seen and x not in NOT_FN:
                seen.add(x)
                out.insert(0, x)
    return rip + out


KNFSD_DIRS = ("fs/lockd/", "fs/nfsd/", "net/sunrpc/", "fs/nfs_common/", "fs/dlm/")


ORIGIN_HEAD = re.compile(r"(stored to memory at|created at)")
ORIGIN_FRAME = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\+0x")


def origin_knfsd(text, scope):
    out, on = [], False
    for ln in str(text or "").splitlines():
        if ORIGIN_HEAD.search(ln):
            on = True
            continue
        if not on:
            continue
        m = ORIGIN_FRAME.match(strip_ts(ln))
        if not m:
            if not ln.strip():
                on = False
            continue
        fl = scope.get(base_fn(m.group(1)))
        if fl and str(fl).startswith(KNFSD_DIRS):
            out.append(m.group(1))
    return out


def classify(block, tgt, scope, bg=None, force_bg="", bg_base=None):
    fr = frames(block)
    hit_t = [f for f in fr if base_fn(f) in tgt]
    hit_s = [f for f in fr if base_fn(f) in scope]
    _cl = head_class(block["head"])
    _nh = norm_head(block["head"])
    bg_why = force_bg or ((bg_base or {}).get(_nh) or "")
    if not bg_why and freq_bg_ok(_cl, bool(hit_t)):
        bg_why = (bg or {}).get(_nh) or ""
    if bg_why and not isinstance(bg_why, str):
        bg_why = (f"it fired with the same head line under {len(bg_why)} different candidates "
                  f"at a place that is not the target - the kernel produces it all the time")
    if bg_why:
        kind = "background"
    elif hit_t:
        kind = "target"
    elif hit_s:
        kind = "in_scope"
    else:
        kind = "out_of_scope"
    files = [scope[base_fn(f)] for f in hit_s]
    tier = None
    if kind == "in_scope":
        tier = ("in_scope_knfsd"
                if any((fl or "").startswith(KNFSD_DIRS) for fl in files)
                else "in_scope_net")
    return {
        "kind": kind,
        "target_overlap": bool(bg_why and hit_t),
        "background_why": bg_why or None,
        "freq_bg_eligible": freq_bg_ok(_cl, bool(hit_t)),
        "scope_tier": tier,
        "report_class": head_class(block["head"]),
        "head": block["head"],
        "frames": fr,
        "target_hit": hit_t,
        "scope_hit": [{"fn": f, "file": scope[base_fn(f)]} for f in hit_s],
        "text": block["text"],
    }


def load_oracles(cid, harness=None):
    p = pathlib.Path(harness) if harness else (S2 / "harness" / f"{cid}.json")
    if not p.is_file():
        raise SystemExit(f"there is no harness: {p}")
    return json.loads(p.read_text()).get("oracle") or []


def kernel_prefixes(kernel):
    p = PREP / "lab.json"
    k = (json.loads(p.read_text()).get("kernels") or {}).get(kernel)
    if k is None:
        raise SystemExit(f"lab.json has no kernel {kernel}")
    return list(k.get("oracle_match") or [])


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dmesg", help="the full dmesg to judge (a file, or '-' for standard input)")
    ap.add_argument("--cand", help="the candidate id (a name for the report)")
    ap.add_argument("--harness", help="**that round's** harness JSON. It is the source of the target function")
    ap.add_argument("--kernel", help="kasan | kcsan - it looks only at that kernel's oracle_match")
    ap.add_argument("--baseline", help="the dmesg from before the run. A block that was **already** there is "
                                      "marked background (it is not thrown away)")
    ap.add_argument("--background", help="a file listing the background head lines (one per line). "
                                        "`--scan-background` makes it. **It applies only to a KCSAN "
                                        "race and a WARNING that did not hit the target** "
                                        "- a defect report does not become background "
                                        "by frequency")
    ap.add_argument("--json", action="store_true",
                    help="the full verdict as JSON")
    ap.add_argument("--as-background", action="store_true",
                    help="treats every block of this dmesg as background (the full baseline)")
    ap.add_argument("--scan-background", metavar="OUT_DIR",
                    help="prints the head lines that are **common to several candidates at a place that is not the "
                         "target** in that round's 4_fuzz and stops (the count is BACKGROUND_MIN, "
                         "5 by default)")
    a = ap.parse_args(argv[1:])

    if a.scan_background:
        for h, cids in sorted(frequent_heads(a.scan_background).items(),
                              key=lambda kv: -len(kv[1])):
            print(h)
            print(f"# {len(cids)} candidates: {','.join(cids[:12])}", file=sys.stderr)
        return 0

    text = sys.stdin.read() if a.dmesg == "-" else pathlib.Path(a.dmesg).read_text(
        errors="replace")
    scope = in_scope_fns()
    pref = kernel_prefixes(a.kernel) if a.kernel else []
    if a.harness:
        tgt = target_fns(load_oracles(a.cand, a.harness), pref)
    elif a.cand:
        tgt = target_fns(load_oracles(a.cand), pref)
        print("warning: it ran with no --harness - it reads the harness of the code directory. "
              "The cid may clash with the round's output", file=sys.stderr)
    else:
        tgt = set()
    tgt = {base_fn(x) for x in tgt}
    if a.cand and not tgt:
        print(f"warning: could not take the target function from the sanitizer oracle of {a.cand} - "
              "classifying with the target verdict turned off", file=sys.stderr)

    bs = blocks(text)
    bg, bg_base = {}, {}
    if a.background:
        p = pathlib.Path(a.background)
        if p.is_file():
            for l in p.read_text(errors="replace").splitlines():
                if l.strip() and not l.startswith("#"):
                    bg[norm_head(l)] = ("it fired with the same head line under several "
                                        "different candidates - the kernel produces it all the time and it is not "
                                        "this candidate's result")
    if a.baseline:
        for b in blocks(pathlib.Path(a.baseline).read_text(errors="replace")):
            bg_base[norm_head(b["head"])] = ("it was already in the baseline dmesg from "
                                             "before the run - this candidate did not produce it")

    _marks = []
    for _i, _l in enumerate(text.splitlines()):
        if "LAB_HARNESS_START" in _l:
            _marks.append((_i, "mutation" if " trigger" in _l else "harness_base"))

    def _zone(i):
        z = "fixture"
        for mi, mz in _marks:
            if mi <= i:
                z = mz
            else:
                break
        return z

    res = [classify(b, tgt, scope, bg,
                    force_bg=("it is the full baseline dmesg - this candidate did not produce it"
                              if a.as_background else ""),
                    bg_base=bg_base)
           for b in bs]
    for _r, _b in zip(res, bs):
        _r["zone"] = _zone(_b.get("i", 0))
    c = collections.Counter(r["kind"] for r in res)

    if a.json:
        tiers = collections.Counter(r["scope_tier"] for r in res if r["scope_tier"])
        kinds = collections.Counter(r["report_class"] for r in res)
        zones = collections.Counter(r.get("zone") for r in res)
        print(json.dumps({"counts": dict(c), "zones": dict(zones),
                          "zones_why":
                              "**which window it fired in**. fixture = before the harness "
                              "sent its first request (produced by the facility or another process - "
                              "it is not a trial) · harness_base = the control run with no variant "
                              "· mutation = a variant run. A target signature is a reproduction in any "
                              "window, and only the fixture window is left out.",
                          "tiers": dict(tiers),
                          "report_classes": dict(kinds),
                          "target_fns": sorted(tgt),
                          "reports": res}, ensure_ascii=False, indent=1))
        return 0 if c["target"] else 1

    print(f"{len(res)} reports   target {c['target']} · in_scope {c['in_scope']} "
          f"· out_of_scope {c['out_of_scope']} · background {c['background']}")
    if tgt:
        print(f"  the target functions: {sorted(tgt)}")
    for r in res:
        mark = {"target": "* target", "in_scope": "(o) in scope",
                "out_of_scope": "· out of scope", "background": "(-) background"}[r["kind"]]
        print(f"  {mark}  {r['head'][:92]}")
        if r["target_hit"]:
            print(f"        the target function it hit: {r['target_hit']}")
        elif r["scope_hit"]:
            print(f"        the in-scope functions: "
                  f"{[h['fn'] + '@' + (h['file'] or '?') for h in r['scope_hit'][:4]]}")
        else:
            print(f"        the top of the stack: {r['frames'][:5]}")
    return 0 if c["target"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
