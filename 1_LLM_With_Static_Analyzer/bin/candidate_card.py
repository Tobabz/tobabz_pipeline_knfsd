#!/usr/bin/env python3
import importlib.util
import csv
import json
import os
import pathlib
import re
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PREP = ROOT / "0_Pipeline_Preparation"
SRC = PREP / (os.environ.get("KERNEL_SRC") or "work/src/linux-7.4-rc4")

_FN = {}
_FN_INDEX = None
_RANGES = {}
_FORBIDDEN = re.compile(
    r"fail(?:ed|ing)?\s+(?:an?\s+)?alloc|allocation\s+failure|fault\s+(?:facility|injection)|"
    r"\b(?:[a-z_]*alloc[a-z_]*|allocation)\s+(?:must\s+)?(?:fail(?:s|ed)?|"
    r"return(?:s|ed)?\s+(?:-ENOMEM|an?\s+(?:error|failure)))|"
    r"/proc/|/sys/|administrator\s+action|local\s+(?:command|operation)|"
    r"insert(?:ed)?\s+(?:sleep|delay)|sleep\s+to\s+(?:widen|force)", re.I)
NON_REMOTE = frozenset(("allocation_failure", "fault_injection",
                        "inserted_delay", "local_admin"))


def _fn_name(name):
    m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_.]*)", str(name or ""))
    return m.group(1) if m else str(name or "").strip()


def _cfuncs():
    spec = importlib.util.spec_from_file_location("_card_cfuncs", HERE / "cfuncs.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ranges(rel):
    if rel not in _RANGES:
        p = SRC / rel
        _RANGES[rel] = _cfuncs().ranges(str(p)) if p.is_file() else []
    return _RANGES[rel]


def _quoted_line(rel, line, quote):
    try:
        lines = (SRC / rel).read_text(errors="replace").splitlines()
        return 1 <= int(line) <= len(lines) and lines[int(line) - 1].strip() == str(quote).strip()
    except (OSError, TypeError, ValueError):
        return False


def _containing_fn(rel, line):
    try:
        hits = [(name, a, b) for name, a, b in _ranges(rel)
                if a <= int(line) <= b]
    except (TypeError, ValueError):
        return None
    return min(hits, key=lambda row: row[2] - row[1])[0] if hits else None


def normalize(card):
    if not isinstance(card, dict):
        return []
    changes = []
    card.setdefault("non_remote_premises", [])
    card.setdefault("race_consequence", None)
    loc, tp, entry = (card.get("location") or {}, card.get("trigger_point") or {},
                      card.get("entry") or {})
    old_fn = str(loc.get("function") or "")
    normalized = _fn_name(old_fn)
    if normalized and normalized != old_fn:
        loc["function"] = normalized
        changes.append({"kind": "function_name_normalized", "from": old_fn,
                        "to": normalized, "where": "location.function"})
        old_fn = normalized
    for where, path in [("entry.call_path", entry.get("call_path") or [])]:
        for i, name in enumerate(list(path)):
            fixed = _fn_name(name)
            if fixed != name:
                path[i] = fixed
                changes.append({"kind": "function_name_normalized", "from": name,
                                "to": fixed, "where": f"{where}[{i}]"})
    for side in ("path_a", "path_b"):
        path = ((card.get("concurrency") or {}).get(side) or [])
        for i, name in enumerate(list(path)):
            fixed = _fn_name(name)
            if fixed != name:
                path[i] = fixed
                changes.append({"kind": "function_name_normalized", "from": name,
                                "to": fixed, "where": f"concurrency.{side}[{i}]"})
    for i, gate in enumerate(card.get("path_gates") or []):
        name, fixed = gate.get("function"), _fn_name(gate.get("function"))
        if fixed != name:
            gate["function"] = fixed
            changes.append({"kind": "function_name_normalized", "from": name,
                            "to": fixed, "where": f"path_gates[{i}].function"})
    rel, line = tp.get("file"), tp.get("line")
    actual = (_containing_fn(rel, line)
              if _quoted_line(rel, line, tp.get("quote")) else None)
    if actual and actual != loc.get("function"):
        before = loc.get("function")
        loc["function"] = actual
        gates = card.get("path_gates") or []
        for i, gate in enumerate(gates):
            if (gate.get("function") == before
                    and all(_containing_fn(gate.get("file"), gate.get(key)) == actual
                            for key in ("line", "reject_line"))):
                gate["function"] = actual
                changes.append({"kind": "trigger_function_corrected", "from": before,
                                "to": actual,
                                "where": f"path_gates[{i}].function"})
        keep_before = any(gate.get("function") == before for gate in gates)
        path = entry.get("call_path") or []
        replaced = False
        if keep_before:
            expanded = []
            for i, name in enumerate(path):
                expanded.append(name)
                if name == before:
                    replaced = True
                    if i + 1 >= len(path) or path[i + 1] != actual:
                        expanded.append(actual)
            path[:] = expanded
        else:
            for i, name in enumerate(path):
                if name == before:
                    path[i], replaced = actual, True
        if path and not replaced and path[-1] != actual:
            path.append(actual)
        for side in ("path_a", "path_b"):
            cpath = ((card.get("concurrency") or {}).get(side) or [])
            for i, name in enumerate(cpath):
                if name == before:
                    cpath[i] = actual
                    changes.append({"kind": "trigger_function_corrected", "from": before,
                                    "to": actual,
                                    "where": f"concurrency.{side}[{i}]"})
        changes.append({"kind": "trigger_function_corrected", "from": before,
                        "to": actual, "where": f"{rel}:{line}"})
    return changes


def review(card):
    corrections = normalize(card)
    warnings = []
    policy = json.dumps({
        "preconditions": card.get("preconditions"),
        "request_sketch": card.get("request_sketch"),
        "condition_values": card.get("condition_values"),
        "assumptions": card.get("assumptions"),
    }, ensure_ascii=False) if isinstance(card, dict) else ""
    for hit in _FORBIDDEN.finditer(policy):
        warnings.append(f"[remote_only_prose] review {hit.group(0)!r}; structured non_remote_premises controls rejection")
    return {"corrections": corrections, "warnings": warnings,
            "errors": validate(card, _normalized=True)}


def function_exists(name):
    global _FN_INDEX
    name = str(name or "").strip()
    if not name:
        return False
    if name not in _FN:
        if _FN_INDEX is None:
            qf = PREP / "work/ql/out/q_fns.csv"
            _FN_INDEX = set()
            if qf.is_file():
                with qf.open(newline="", encoding="utf-8") as f:
                    _FN_INDEX.update(r.get("name") for r in csv.DictReader(f))
        if name in _FN_INDEX:
            _FN[name] = True
        else:
            pat = rf"(^|[^[:alnum:]_]){re.escape(name)}[[:space:]]*\("
            p = subprocess.run([
                "grep", "-R", "-q", "-E", "--include=*.c", "--include=*.h",
                "--exclude-dir=.git", pat, "."], cwd=SRC,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _FN[name] = p.returncode == 0
    return _FN[name]


def _nlm_limit(card):
    p = ROOT / "2_LLM_Harness_Seed_Generator/bin/concurrency.py"
    spec = importlib.util.spec_from_file_location("_card_concurrency", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.card_limit(card)


def validate(card, _normalized=False):
    if not isinstance(card, dict) or not card.get("trigger_point"):
        return []
    if not _normalized:
        normalize(card)
    bad = []
    loc, tp, entry = (card.get("location") or {}, card.get("trigger_point") or {},
                      card.get("entry") or {})
    rel, line, fn = tp.get("file"), tp.get("line"), loc.get("function")
    ranges = [r for r in _ranges(rel) if r[0] == fn]
    if not ranges or not isinstance(line, int) or not any(a <= line <= b for _n, a, b in ranges):
        bad.append(f"[trigger_outside_function] {rel}:{line} is not inside {fn}")
    for name in entry.get("call_path") or []:
        if not function_exists(name):
            bad.append(f"[missing_call_path_function] {name!r} does not exist in Linux 7.4-rc4")
    for side in ("path_a", "path_b"):
        for name in ((card.get("concurrency") or {}).get(side) or []):
            if not function_exists(name):
                bad.append(f"[missing_call_path_function] {name!r} from concurrency.{side} does not exist")
    sketch = {int(row.get("step")): row for row in card.get("request_sketch") or []
              if isinstance(row.get("step"), int)}
    for no, gate in enumerate(card.get("path_gates") or [], 1):
        grel, gfn = gate.get("file"), gate.get("function")
        line, reject = gate.get("line"), gate.get("reject_line")
        spans = [r for r in _ranges(grel) if r[0] == gfn]
        if not spans or not all(isinstance(n, int) and
                                any(a <= n <= b for _name, a, b in spans)
                                for n in (line, reject)):
            bad.append(f"[path_gate_outside_function] gate {no} lines {grel}:{line}/{reject} "
                       f"are not both inside {gfn}")
        if gfn not in (entry.get("call_path") or []):
            bad.append(f"[path_gate_off_path] gate {no} function {gfn!r} is not in entry.call_path")
        if not _quoted_line(grel, line, gate.get("quote")):
            bad.append(f"[path_gate_quote] gate {no} quote does not match {grel}:{line}")
        ctl = gate.get("controlled_by") or {}
        step, field = ctl.get("step"), str(ctl.get("field") or "")
        fields = {str(x.get("field") or "") for x in
                  (sketch.get(step) or {}).get("fields") or []}
        if not step or field not in fields:
            bad.append(f"[path_gate_controller] gate {no} names missing request_sketch "
                       f"step/field {step}:{field!r}")
    if loc.get("class") == "concurrency" and not str(card.get("race_consequence") or "").strip():
        bad.append("[race_consequence] concurrency cards must name the damaging memory or state consequence")
    premises = card.get("non_remote_premises") or []
    unknown = sorted(set(premises) - NON_REMOTE)
    if len(premises) != len(set(premises)):
        bad.append("[non_remote_premises] duplicate values are not allowed")
    if unknown:
        bad.append(f"[non_remote_premises] unknown values {unknown}")
    if premises:
        bad.append(f"[remote_only_policy] structured non_remote_premises={sorted(set(premises))}")
    limit = _nlm_limit(card)
    if limit:
        bad.append(f"[{limit['kind']}] {limit['why']}")
    return bad
