#!/usr/bin/env python3
"""The Q2 verdict classifies instrumented-kernel reports by the S0 scope.

    target        a sanitizer defect head matches the candidate target. For KCSAN,
                  compare the top function of each access stack. A leak is the exception:
                  its allocation backtrace must pass through the target with baseline zero
    in_scope      the defect head is inside S0 scope but is not the candidate target
    caller_only   an in-scope function appears only below the head as a caller; it is kept
                  but does not count as target or in_scope
    out_of_scope  the defect head has no S0-scope function; the report is kept in full
    background    it was already in baseline dmesg or an eligible head signature fired
                  under several candidates; it is kept in full but removed from target

"Target" means only that a report fired at the attributed target. Whether it is a
vulnerability is assessed by a person.

The single source for scope membership is `scope.json` through `scopelib.py`.
`surface.jsonl` supplies functions from compiled translation units; exact/glob header files are
scanned as well so an inline header function can be judged by the same rule.
"""
import argparse
import collections
import copy
import hashlib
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
KNOWN_BENIGN_RACES = S4 / "known_benign_races.json"
_KNOWN_WARNED = set()

REPORT_KEYS = ("target_reports", "in_scope_reports", "caller_in_scope_reports",
               "out_of_scope_reports", "background_reports")

DEFECT_CLASSES = ("kasan", "kmsan", "ubsan", "kfence", "refcount", "oops",
                  "bug_at", "panic", "list_corruption")


def freq_bg_ok(report_class, hit_target, signature=""):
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


ACCESS = re.compile(r"(?:read|write|read-write).* by task|race at unknown origin")
FRAME_OFFSET = re.compile(
    r"^(?:\[[^\]]*\]\s*)?\??\s*([A-Za-z_][A-Za-z0-9_.]{2,})"
    r"\+(0x[0-9a-f]+)(?:/0x[0-9a-f]+)?")
REPORT_PLUMBING = {"dump_stack_lvl", "print_report", "kasan_report",
                   "kmsan_report", "check_memory_region",
                   "srso_alias_return_thunk"}


def head_functions(report):
    head = str(report.get("head") or "")
    inline = [x for m in INLINE.finditer(head) for x in m.groups() if x]
    cls = report.get("report_class") or head_class(head)
    if inline:
        return [base_fn(x) for x in inline[:2 if cls == "kcsan" else 1]]
    for line in str(report.get("text") or "").splitlines():
        m = RIP.match(line)
        if m:
            return [base_fn(m.group(1))]
    for fn in report.get("frames") or []:
        if base_fn(fn) not in REPORT_PLUMBING:
            return [base_fn(fn)]
    return []


def race_signature(report):
    if (report.get("report_class") or head_class(report.get("head") or "")) != "kcsan":
        return ""
    tops, waiting = [], False
    for line in str(report.get("text") or "").splitlines():
        clean = strip_ts(line)
        if ACCESS.search(clean):
            waiting = True
            continue
        if waiting:
            m = FRAME_OFFSET.match(clean)
            if m:
                tops.append(f"{base_fn(m.group(1))}+{m.group(2)}")
                waiting = False
    if not tops:
        tops = head_functions(report)
    return " / ".join(sorted(tops[:2]))


def report_signature(report):
    race = race_signature(report)
    return "race:" + race if race else norm_head(report.get("head"))


def _sha256(path):
    h = hashlib.sha256()
    with pathlib.Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _kernel_identity(profile):
    lab = json.loads((PREP / "lab.json").read_text(encoding="utf-8"))
    row = (lab.get("kernels") or {}).get(profile) or {}
    release = str(row.get("version") or "")
    module = PREP / "work" / "build" / str(profile) / "net/sunrpc/sunrpc.ko"
    return release, (_sha256(module) if module.is_file() else "")


def load_known_benign_races(profile, path=None, current_kernel="",
                            current_build="", warn=None):
    if str(profile or "") != "kcsan":
        return {}
    p = pathlib.Path(path or KNOWN_BENIGN_RACES)
    warn = warn or (lambda message: print(f"warning: {message}", file=sys.stderr))
    if not p.is_file():
        key = (str(p), "missing")
        if key not in _KNOWN_WARNED:
            _KNOWN_WARNED.add(key)
            warn(f"known-benign KCSAN race list is missing: {p}")
        return {}
    try:
        release, build = current_kernel, current_build
        if not release or not build:
            actual_release, actual_build = _kernel_identity(profile)
            release = release or actual_release
            build = build or actual_build
        raw = json.loads(p.read_text(encoding="utf-8"))
        entries = raw.get("races", []) if isinstance(raw, dict) else raw
        out = {}
        for entry in entries:
            if entry.get("kernel") != release:
                continue
            if entry.get("build") != build:
                key = (str(p), release, build, entry.get("build"))
                if key not in _KNOWN_WARNED:
                    _KNOWN_WARNED.add(key)
                    warn("known-benign KCSAN race list does not match this build "
                         f"({build or 'missing'}; list has {entry.get('build') or 'missing'}) - "
                         "no human-curated suppression was applied")
                continue
            site = str(entry.get("site") or "").strip()
            if site:
                out[site] = dict(entry)
        return out
    except (OSError, ValueError, TypeError) as e:
        key = (str(p), type(e).__name__, str(e))
        if key not in _KNOWN_WARNED:
            _KNOWN_WARNED.add(key)
            warn(f"could not read known-benign KCSAN races from {p}: {e}")
        return {}


def known_benign_why(report, known_benign):
    if (report.get("report_class") or head_class(report.get("head") or "")) != "kcsan":
        return ""
    site = report_signature(report).removeprefix("race:")
    entry = (known_benign or {}).get(site)
    if not entry:
        return ""
    source = str(entry.get("source") or "unspecified source")
    reason = str(entry.get("reason") or "human-reviewed recurring race")
    return f"known benign (human-curated) at `{site}`; {source}; {reason}"


def frequent_heads(out_dir, min_cands=None, classes=FREQ_BG_CLASSES,
                   include_targets=False, extra=()):
    min_cands = BG_MIN if min_cands is None else min_cands
    seen = collections.defaultdict(set)
    d = pathlib.Path(out_dir)
    records = []
    for p in sorted(d.glob("fuzz/*.json")):
        if p.name.count(".") != 2:
            continue
        try:
            r = json.loads(p.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        records.append((r.get("cand_id") or p.name.split(".")[0], r))
    records += [(r.get("cand_id") or "?", r) for r in extra]
    for cid, r in records:
        ks = list(REPORT_KEYS)
        for k in ks:
            for rep in r.get(k) or []:
                cls = rep.get("report_class") or head_class(rep.get("head") or "")
                if classes and cls not in classes:
                    continue
                if k == "target_reports" and not include_targets \
                        and cls != "kcsan":
                    continue
                seen[report_signature(rep)].add(cid)
    return {h: sorted(c) for h, c in seen.items()
            if len(c) >= min_cands}


def result_background_why(report, background_heads, known_benign=None):
    existing = str(report.get("background_why") or "")
    cls = report.get("report_class") or head_class(report.get("head") or "")
    if existing and (cls != "kcsan" or "baseline" in existing):
        return existing
    if str(report.get("variant")) == "baseline":
        return "it was already in the baseline dmesg from before the run - this pair did not produce it"
    curated = known_benign_why(report, known_benign)
    if curated:
        return curated
    key = report_signature(report)
    if not freq_bg_ok(cls, bool(report.get("target_hit")), key):
        return ""
    candidates = background_heads.get(key)
    if candidates:
        if key.startswith("race:"):
            return (f"the KCSAN race location `{key[5:]}` fired under "
                    f"{len(candidates)} different candidates")
        return (f"it fired with the same head line under {len(candidates)} different candidates "
                f"at a place that is not the target - the kernel produces it all the time")
    return ""


def result_target_reports(result, background_heads, known_benign=None):
    if known_benign is None:
        known_benign = load_known_benign_races(result.get("kernel"))
    return [r for r in (result.get("target_reports") or [])
            if not result_background_why(r, background_heads, known_benign)]


def result_in_scope_reports(result, background_heads, known_benign=None):
    if known_benign is None:
        known_benign = load_known_benign_races(result.get("kernel"))
    return [r for r in (result.get("in_scope_reports") or [])
            if not result_background_why(r, background_heads, known_benign)]


def result_background_reports(result, background_heads, known_benign=None):
    if known_benign is None:
        known_benign = load_known_benign_races(result.get("kernel"))
    return ([(r, result_background_why(r, background_heads, known_benign))
             for key in ("target_reports", "in_scope_reports")
             for r in (result.get(key) or [])
             if result_background_why(r, background_heads, known_benign)]
            + [(r, r.get("background_why") or "it was classified as background")
               for r in (result.get("background_reports") or [])])


def result_attribution(result, background_heads, known_benign=None):
    if result_target_reports(result, background_heads, known_benign) or any(
            r.get("verdict") == "reported" for r in (result.get("leak_reports") or [])):
        return "target"
    if result_in_scope_reports(result, background_heads, known_benign):
        return "in_scope"
    if result.get("indeterminate_reports") or result.get("verdict") == "unjudged":
        return "indeterminate"
    if result.get("verdict") == "not_run":
        return "not_run"
    if result.get("verdict") in {"not_reproduced", "exhausted", "blocked",
                                 "error", "crashed"}:
        return "not_reproduced"
    if result_background_reports(result, background_heads, known_benign):
        return "background"
    return None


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
    sys.path.insert(0, str(PREP / "bin"))
    import scopelib
    sys.path.insert(0, str(ROOT / "1_LLM_With_Static_Analyzer/bin"))
    import cfuncs
    src = PREP / (os.environ.get("KERNEL_SRC") or "work/src/linux-7.4-rc4")
    for rel in scopelib.matched_files(PREP, src):
        if not scopelib.ok(PREP, rel):
            continue
        hp = src / rel
        for fn, _a, _b in cfuncs.scan(hp.read_text(encoding="utf-8", errors="replace")):
            out.setdefault(fn, rel)
    return out


def target_fns(oracles, kernel_prefixes):
    out = set()
    for o in oracles or []:
        kind = o.get("kind") or ""
        m = o.get("match") or ""
        if kind == "sanitizer" and kernel_prefixes and not any(
                m.startswith(p) for p in kernel_prefixes):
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


def classify(block, tgt, scope, bg=None, force_bg="", bg_base=None,
             known_benign=None):
    fr = frames(block)
    heads = head_functions({"head": block["head"], "text": block["text"],
                            "frames": fr, "report_class": head_class(block["head"])})
    hit_t = [f for f in heads if base_fn(f) in tgt]
    hit_s = [f for f in heads if base_fn(f) in scope]
    caller_s = [f for f in fr if base_fn(f) in scope and base_fn(f) not in set(heads)]
    _cl = head_class(block["head"])
    _rep = {"head": block["head"], "text": block["text"],
            "frames": fr, "report_class": _cl}
    _key = report_signature(_rep)
    _nh = norm_head(block["head"])
    bg_why = force_bg or ((bg_base or {}).get(_nh) or "")
    if not bg_why:
        bg_why = known_benign_why(_rep, known_benign)
    if not bg_why and freq_bg_ok(_cl, bool(hit_t), _key):
        bg_why = (bg or {}).get(_key) or ""
    if bg_why and not isinstance(bg_why, str):
        bg_why = (f"it fired with the same head line under {len(bg_why)} different candidates "
                  f"at a place that is not the target - the kernel produces it all the time")
    if bg_why:
        kind = "background"
    elif hit_t:
        kind = "target"
    elif hit_s:
        kind = "in_scope"
    elif caller_s:
        kind = "caller_in_scope"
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
        "freq_bg_eligible": freq_bg_ok(_cl, bool(hit_t), _key),
        "scope_tier": tier,
        "report_class": head_class(block["head"]),
        "head": block["head"],
        "head_fns": heads,
        "frames": fr,
        "target_hit": hit_t,
        "scope_hit": [{"fn": f, "file": scope[base_fn(f)]} for f in hit_s],
        "caller_scope_hit": [{"fn": f, "file": scope[base_fn(f)]} for f in caller_s],
        "text": block["text"],
    }


def _stack_report(report):
    return bool(report.get("frames") or report.get("text")) and \
        (report.get("oracle_kind") in (None, "", "sanitizer", "leak")
         or report.get("report_class") in FREQ_BG_CLASSES + DEFECT_CLASSES)


def _reclassify_report(report, tgt, scope, original_kind):
    r = copy.deepcopy(report)
    r["stored_kind"] = original_kind
    if not _stack_report(r):
        r["kind"] = original_kind
        return r
    if r.get("oracle_kind") == "leak":
        frames_ = [base_fn(f) for f in (r.get("frames") or [])]
        leak_targets = set(tgt) | {
            base_fn(f) for f in (r.get("target_hit") or [])}
        hit_t = [f for f in frames_ if f in leak_targets]
        hit_s = [f for f in frames_ if f in scope]
        baseline_objects = r.get("baseline_objects")
        baseline_clear = (not r.get("in_baseline") and
                          baseline_objects in (None, "", 0, "0"))
        if hit_t and baseline_clear:
            kind = "target"
        elif not baseline_clear:
            kind = "background"
            r.setdefault("background_why",
                         "the leak was present in the baseline; this pair did not produce it")
        elif hit_s:
            kind = "in_scope"
        else:
            kind = "out_of_scope"
        r.update({
            "kind": kind,
            "head_fns": head_functions(r),
            "target_hit": hit_t,
            "scope_hit": [{"fn": f, "file": scope[f]} for f in hit_s],
            "caller_scope_hit": [],
        })
        return r
    heads = head_functions(r)
    frames_ = [base_fn(f) for f in (r.get("frames") or [])]
    hit_t = [f for f in heads if f in tgt]
    hit_s = [f for f in heads if f in scope]
    caller_s = [f for f in frames_ if f in scope and f not in set(heads)]
    kind = ("target" if hit_t else "in_scope" if hit_s else
            "caller_in_scope" if caller_s else "out_of_scope")
    r.update({
        "kind": kind,
        "head_fns": heads,
        "target_hit": hit_t,
        "scope_hit": [{"fn": f, "file": scope[f]} for f in hit_s],
        "caller_scope_hit": [{"fn": f, "file": scope[f]} for f in caller_s],
    })
    return r


def result_target_fns(harness, prefixes=()):
    out = {base_fn(x) for x in target_fns(harness.get("oracle") or [], prefixes)}
    trigger = ((harness.get("trigger_point") or {}).get("function")
               or (harness.get("target") or {}).get("function"))
    if trigger:
        out.add(base_fn(trigger))
    return out


def fixture_lab_reports(reports, defect_classes=DEFECT_CLASSES, scope=None):
    scope = scope if scope is not None else in_scope_fns()
    out, seen = [], set()
    for report in reports:
        if report.get("zone") != "fixture":
            continue
        if report.get("kind") not in ("target", "in_scope"):
            continue
        if defect_classes and report.get("report_class") not in defect_classes:
            continue
        heads = [fn for fn in head_functions(report) if fn in scope]
        if not heads:
            continue
        key = (report.get("execution"), report_signature(report), report.get("kind"))
        if key in seen:
            continue
        seen.add(key)
        row = copy.deepcopy(report)
        row.update({"source": "fixture_zone", "scope_fns": heads[:6]})
        out.append(row)
    return out


def report_occurrences(results):
    out = collections.defaultdict(set)
    for result in results:
        pair = f"{result.get('cand_id')}×{result.get('kernel')}"
        for key in REPORT_KEYS:
            for report in result.get(key) or []:
                out[report_signature(report)].add(pair)
    return {signature: sorted(pairs) for signature, pairs in out.items()}


def target_pair_novelty(results, occurrences=None):
    occurrences = occurrences if occurrences is not None else report_occurrences(results)
    out = {"new": [], "repeated": []}
    for result in results:
        reports = result.get("target_reports") or []
        if not reports:
            continue
        pair = f"{result.get('cand_id')}×{result.get('kernel')}"
        repeated = any(any(other != pair for other in occurrences.get(
            report_signature(report), [])) for report in reports)
        out["repeated" if repeated else "new"].append(pair)
    return out


def hydrate_classified_reports(result, dmesg_dir):
    d = copy.deepcopy(result)
    root = pathlib.Path(dmesg_dir)
    cid, kernel = d.get("cand_id"), d.get("kernel")
    seen = set()
    for key in REPORT_KEYS:
        for report in d.get(key) or []:
            seen.add((key, report.get("head"), report.get("text"),
                      str(report.get("execution"))))
    for path in sorted(root.glob(f"{cid}.{kernel}.*.class.json")):
        try:
            classified = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        parts = path.name.split(".")
        execution = parts[2] if len(parts) > 2 else ""
        execution = int(execution) if execution.isdigit() else execution
        for report in classified.get("reports") or []:
            kind = report.get("kind")
            key = f"{kind}_reports"
            if key not in REPORT_KEYS or report.get("zone") == "fixture":
                continue
            ident = (key, report.get("head"), report.get("text"), str(execution))
            if ident in seen:
                continue
            seen.add(ident)
            row = copy.deepcopy(report)
            row.setdefault("execution", execution)
            row.setdefault("oracle_kind", "sanitizer")
            d.setdefault(key, []).append(row)
    return d


def rejudge_result(result, harness, background_heads, scope=None, prefixes=(),
                   known_benign=None):
    d = copy.deepcopy(result)
    scope = in_scope_fns() if scope is None else scope
    tgt = result_target_fns(harness or {}, prefixes)
    if known_benign is None:
        known_benign = load_known_benign_races(d.get("kernel"))
    rows, seen = [], set()
    for key in REPORT_KEYS:
        original_kind = key[:-8]
        for report in d.get(key) or []:
            ident = (report.get("head"), report.get("variant"), report.get("mutation"),
                     report.get("trial"), report.get("oracle_kind"), report.get("text"))
            if ident in seen:
                continue
            seen.add(ident)
            rows.append(_reclassify_report(report, tgt, scope, original_kind))

    judged = [copy.deepcopy(row) for row in (d.get("leak_judged") or [])
              if row.get("oracle_kind") == "leak"]
    d["leak_judged"] = judged
    d["leak_reports"] = [r for r in judged if r.get("verdict") == "reported"]

    for key in REPORT_KEYS:
        d[key] = []
    for r in rows:
        why = result_background_why(r, background_heads, known_benign)
        if why:
            r["background_why"] = why
            r["target_overlap"] = bool(r.get("target_hit"))
            kind = "background"
        else:
            kind = r.get("kind") or "out_of_scope"
        d.setdefault(f"{kind}_reports", []).append(r)

    d["report_counts"] = {
        "target": len(d["target_reports"]),
        "in_scope": len(d["in_scope_reports"]),
        "caller_in_scope": len(d["caller_in_scope_reports"]),
        "out_of_scope": len(d["out_of_scope_reports"]),
        "background": len(d["background_reports"]),
        "indeterminate": len(d.get("indeterminate_reports") or []),
    }
    limits = d.get("limits") or []
    if any(x.get("kind") == "concurrency_inexpressible" for x in limits) \
        and not int((d.get("executions") or d.get("mutations") or {}).get("run") or 0):
        d["verdict"] = "not_run"
        d["run_state"] = "not run"
        d["verdict_why"] = "the harness marked this concurrency as inexpressible; no S4 run occurred"
    elif d.get("target_reports"):
        d["verdict"] = "reported"
        kinds = collections.Counter(
            r.get("report_class") or r.get("oracle_kind") or "sanitizer"
            for r in d["target_reports"])
        d["verdict_why"] = " · ".join(
            f"**{n} {k.upper()} target report{'s' if n != 1 else ''}** - "
            + ("the leak allocation backtrace passes the candidate target and the baseline count is zero"
               if k == "leak" else "the defect head matches the candidate target")
            for k, n in sorted(kinds.items())) + \
            ". Whether it is a vulnerability is for a person to say."
    elif d.get("verdict") in ("reported", "oracle_hit"):
        d["verdict"] = "not_reproduced"
        d["verdict_why"] = (
            "no defect head matched the candidate target; reports were retained as in-scope, "
            "caller-in-scope, out-of-scope, or background evidence")
    d["rejudge"] = {"rule": "head-v2-leak-backtrace", "target_fns": sorted(tgt)}
    return d


def load_oracles(cid, harness=None):
    p = pathlib.Path(harness) if harness else (S2 / "harness" / f"{cid}.json")
    if not p.is_file():
        raise SystemExit(f"there is no harness: {p}")
    return json.loads(p.read_text()).get("oracle") or []


def load_harness(cid, harness=None):
    p = pathlib.Path(harness) if harness else (S2 / "harness" / f"{cid}.json")
    if not p.is_file():
        raise SystemExit(f"there is no harness: {p}")
    return json.loads(p.read_text())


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
                                        "`--scan-background` makes it. **It applies to a KCSAN "
                                        "race regardless of target overlap, and to a WARNING that did not hit the target** "
                                        "- a defect report does not become background "
                                        "by frequency")
    ap.add_argument("--json", action="store_true",
                    help="the full verdict as JSON")
    ap.add_argument("--as-background", action="store_true",
                    help="treats every block of this dmesg as background (the full baseline)")
    ap.add_argument("--scan-background", metavar="OUT_DIR",
                    help="prints KCSAN race locations (target overlap included) and non-target WARNING heads "
                         "that are **common to several candidates** in that round's 4_fuzz and stops "
                         "(the count is BACKGROUND_MIN, "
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
        tgt = result_target_fns(load_harness(a.cand, a.harness), pref)
    elif a.cand:
        tgt = result_target_fns(load_harness(a.cand), pref)
        print("warning: it ran with no --harness - it reads the harness of the code directory. "
              "The cid may clash with the round's output", file=sys.stderr)
    else:
        tgt = set()
    tgt = {base_fn(x) for x in tgt}
    known_benign = load_known_benign_races(a.kernel)
    if a.cand and not tgt:
        print(f"warning: could not take the target function from the card trigger or oracle of {a.cand} - "
              "classifying with the target verdict turned off", file=sys.stderr)

    bs = blocks(text)
    bg, bg_base = {}, {}
    if a.background:
        p = pathlib.Path(a.background)
        if p.is_file():
            for l in p.read_text(errors="replace").splitlines():
                if l.strip() and not l.startswith("#"):
                    key = l.strip() if l.startswith("race:") else norm_head(l)
                    bg[key] = ("it fired at the same KCSAN race location under several "
                               "different candidates - it is background even when a candidate target matches"
                               if key.startswith("race:") else
                               "it fired with the same head line under several different candidates - "
                               "the kernel produces it all the time and it is not this candidate's result")
    if a.baseline:
        for b in blocks(pathlib.Path(a.baseline).read_text(errors="replace")):
            bg_base[norm_head(b["head"])] = ("it was already in the baseline dmesg from "
                                             "before the run - this candidate did not produce it")

    _marks = []
    for _i, _l in enumerate(text.splitlines()):
        if "LAB_HARNESS_START" in _l:
            _marks.append((_i, "execution" if " trigger" in _l else "harness_base"))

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
                    bg_base=bg_base, known_benign=known_benign)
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
                              "it is not a trial) · harness_base = the declared control run "
                              "· execution = one exact-seed run. A target signature is a reproduction in any "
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
        if r["kind"] == "caller_in_scope":
            print(f"  (.) in-scope caller only  {r['head'][:92]}")
            print("        the in-scope callers: "
                  f"{[h['fn'] + '@' + (h['file'] or '?') for h in r['caller_scope_hit'][:4]]}")
            continue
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
