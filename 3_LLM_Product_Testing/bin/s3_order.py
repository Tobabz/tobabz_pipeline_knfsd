#!/usr/bin/env python3
import argparse
import json
import pathlib
import re


CALLBACK_REGISTRATION = re.compile(
    r"\b((?:DECLARE|INIT)_[A-Z_]*WORK|timer_setup(?:_on_stack)?|setup_timer|DEFINE_TIMER)"
    r"\s*\((.*?)(?:\)\s*;|\)\s*$)", re.M | re.S)


def paths_of(expected):
    if isinstance(expected, dict):
        return {k: list(expected.get(k) or []) for k in ("path_a", "path_b")}
    return {"path": list(expected or [])}


def callback_registration(source_root, harness, function):
    root = pathlib.Path(source_root) if source_root else None
    if not root or not root.is_dir() or not function:
        return None
    locations = harness.get("expected_order_locations") or {}
    files = [str((locations.get(function) or {}).get("file") or ""),
             str((harness.get("trigger_point") or {}).get("file") or "")]
    for rel in dict.fromkeys(x for x in files if x):
        path = root / rel
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for match in CALLBACK_REGISTRATION.finditer(text):
            if not re.search(rf"\b{re.escape(function)}\b", match.group(2)):
                continue
            line = text.count("\n", 0, match.start()) + 1
            quote = text.splitlines()[line - 1].strip()
            return {"file": rel, "line": line, "quote": quote,
                    "registration": match.group(1), "callback": function}
    return None


def make_plan(harness, available, symbols=(), source_root=None):
    available, symbols = set(available), set(symbols)
    paths, planned, untraceable = paths_of(harness.get("expected_order")), {}, []
    for name, path in paths.items():
        planned[name] = [fn for fn in path if fn in available]
        untraceable += [fn for fn in path if fn not in available]
    trigger_fn = str((harness.get("trigger_point") or {}).get("function")
                     or (harness.get("target") or {}).get("function") or "")
    probe = trigger_fn if trigger_fn and trigger_fn not in available and trigger_fn in symbols else None
    if probe:
        for name, path in paths.items():
            if trigger_fn in path and trigger_fn not in planned[name]:
                planned[name].append(trigger_fn)
        untraceable = [x for x in untraceable if x != trigger_fn]
    background = []
    for name, path in planned.items():
        evidence = callback_registration(source_root, harness, path[0] if path else None)
        if evidence:
            background.append({"path": name, "traceable": path,
                               "evidence": evidence})
    background_names = {row["path"] for row in background}
    if background and any(path and name not in background_names
                          for name, path in planned.items()):
        remote = {name: path for name, path in planned.items()
                  if name not in background_names}
    else:
        background, remote = [], planned
    gate_plan = []
    for i, gate in enumerate(harness.get("path_gates") or [], 1):
        step_i = next((j for j, step in enumerate(harness.get("steps") or [])
                       if i in (step.get("passes") or [])), None)
        step = (harness.get("steps") or [])[step_i] if step_i is not None else {}
        sent_field = next((x.get("field") for x in step.get("gate_fields") or []
                           if x.get("gate") == i),
                          (gate.get("controlled_by") or {}).get("field"))
        gate_plan.append(dict(gate, number=i, harness_step=step_i,
                              sent_field=sent_field))
    return {
        "expected": paths,
        "traceable": remote,
        "background_paths": background,
        "filters": sorted({fn for path in planned.values() for fn in path if fn in available}),
        "untraceable": sorted(set(untraceable)),
        "trigger_function": trigger_fn,
        "trigger_probe": probe,
        "trigger_line_only": bool(trigger_fn and trigger_fn not in available and not probe),
        "trigger_point": harness.get("trigger_point"),
        "source_root": str(source_root or ""),
        "function_locations": harness.get("expected_order_locations") or {},
        "path_gates": gate_plan,
    }


def _credited_prefix(expected, observed, first_stack):
    if not observed or not first_stack or observed[0] not in expected:
        return []
    at = expected.index(observed[0])
    if at == 0:
        return []
    call_order = list(reversed(list(dict.fromkeys(first_stack))))
    needed = expected[:at + 1]
    pos = 0
    for fn in call_order:
        if pos < len(needed) and fn == needed[pos]:
            pos += 1
    return expected[:at] if pos == len(needed) else []


def order_result(expected, observed, first_stack=()):
    expected, observed = list(expected), list(observed)
    credited = _credited_prefix(expected, observed, first_stack)
    if credited:
        observed = credited + observed
    at, matched = 0, []
    for fn in observed:
        if at < len(expected) and fn == expected[at]:
            matched.append(fn)
            at += 1
    missing = expected[at:]
    out_of_order = []
    if missing:
        positions = {fn: i for i, fn in enumerate(observed)}
        for a, b in zip(expected, expected[1:]):
            if a in positions and b in positions and positions[a] > positions[b]:
                out_of_order.append([a, b])
    return {"passed": not missing, "matched": matched,
            "credited_pre_window": credited,
            "last_seen": matched[-1] if matched else None,
            "first_missing": missing[0] if missing else None,
            "missing": missing, "out_of_order": out_of_order}


def _zone(lines, cid, zone):
    owner = "BACKGROUND" if zone == "BG" else cid
    start, end = f"S3 {owner} {zone}_START", f"S3 {owner} {zone}_END"
    keep, active = [], False
    for line in lines:
        if start in line:
            active = True
            continue
        if end in line:
            active = False
            break
        if active:
            keep.append(line)
    return keep


def events(text, cid, functions, zone="HARNESS"):
    functions = set(functions)
    out = []
    for line in _zone(text.splitlines(), cid, zone):
        stack = re.search(r"(?:=>|<-)\s*([A-Za-z_][A-Za-z0-9_.]*)", line)
        if stack and out and not re.search(r"\b\d+\.\d+:", line):
            fn = stack.group(1)
            if fn in functions and fn not in out[-1]["stack"]:
                out[-1]["stack"].append(fn)
            continue
        ts = re.search(r"\b(\d+\.\d+):", line)
        traced = re.search(r"\b\d+\.\d+:\s+([A-Za-z_][A-Za-z0-9_.]*)\b", line)
        fn = traced.group(1) if traced else None
        if fn not in functions:
            fn = next((x for x in functions
                       if re.search(rf"\({re.escape(x)}\+0x[0-9a-f]+", line)), None)
        if fn:
            caller = re.search(r"<-\s*([A-Za-z_][A-Za-z0-9_.]*)", line)
            callers = [fn]
            if caller and caller.group(1) in functions:
                callers.append(caller.group(1))
            out.append({"function": fn,
                        "timestamp": float(ts.group(1)) if ts else None,
                        "line": line.strip()[:500], "stack": callers})
    return out


def step_events(text, cid, functions):
    lines, groups, active, kept = text.splitlines(), [], None, []
    start = re.compile(rf"S3 {re.escape(cid)} STEP_START (\S+)")
    end = re.compile(rf"S3 {re.escape(cid)} STEP_END (\S+)")
    for line in lines:
        m = start.search(line)
        if m:
            active, kept = m.group(1), []
            continue
        m = end.search(line)
        if m and active == m.group(1):
            wrapped = [f"S3 {cid} HARNESS_START", *kept,
                       f"S3 {cid} HARNESS_END"]
            groups.append({"step": active,
                           "events": events("\n".join(wrapped), cid, functions)})
            active, kept = None, []
            continue
        if active is not None:
            kept.append(line)
    return groups


def measured_source_line(gcov, file, line, function, locations, source_root=None):
    key = f"{file}:{line}"
    row = dict((gcov.get("lines") or {}).get(key) or {})
    row.update({"key": key, "original_line": line, "used_line": line})
    if not (row.get("measured") is True and row.get("count") is None):
        return row
    if source_root:
        try:
            source_lines = (pathlib.Path(source_root) / file).read_text(
                errors="replace").splitlines()
            source_text = source_lines[line - 1] if 0 < line <= len(source_lines) else ""
        except OSError:
            source_text = ""
        if re.fullmatch(r"};?", source_text.strip()):
            row["substitution_blocked_reason"] = (
                "the measured original line is a closing brace; the next code line "
                "can be outside its block")
            return row
    location = (locations or {}).get(function) or {}
    span = location.get("line")
    if location.get("file") != file or not (
            isinstance(span, list) and len(span) == 2 and
            span[0] <= line <= span[1]):
        return row
    counts = (gcov.get("line_counts") or {}).get(file) or {}
    for candidate in range(line + 1, span[1] + 1):
        count = counts.get(str(candidate))
        if isinstance(count, int):
            row.update({
                "count": count,
                "used_line": candidate,
                "used_key": f"{file}:{candidate}",
                "substitution_reason": (
                    "the measured original line has count=null because it is not code; "
                    "used the first following code line in the same function"),
            })
            break
    return row


def path_gate_results(plan, gcov, run, trace_text, cid):
    lines = gcov.get("lines") or {}
    groups = {g.get("step"): g for g in step_events(
        trace_text, cid, {x for p in plan.get("traceable", {}).values() for x in p})}
    responses = {x.get("i"): x for x in (run.get("steps") or []) if isinstance(x.get("i"), int)}
    out = []
    for gate in plan.get("path_gates") or []:
        file, line, reject = gate.get("file"), gate.get("line"), gate.get("reject_line")
        locations = plan.get("function_locations") or {}
        hit_row = measured_source_line(
            gcov, file, line, gate.get("function"), locations,
            plan.get("source_root"))
        reject_key = f"{file}:{reject}"
        reject_row = dict(lines.get(reject_key) or {})
        reject_row.update({"key": reject_key, "original_line": reject,
                           "used_line": reject})
        hit, rejected = hit_row.get("count"), reject_row.get("count")
        verdict = ("rejected" if isinstance(rejected, int) and rejected > 0 else
                   "passed" if isinstance(hit, int) and hit > 0 else "not_reached")
        step = gate.get("harness_step")
        marker = f"steps:{step}" if step is not None else None
        grp = groups.get(marker) or {"events": []}
        out.append({**gate, "condition_count": hit, "reject_count": rejected,
                    "condition_line_measurement": hit_row,
                    "reject_line_measurement": reject_row,
                    "verdict": verdict, "server_response": responses.get(step),
                    "trace_events": (grp.get("events") or [])[-20:]})
    return out


def judge(plan, trace_text, gcov, cid, strong_signal=False, run=None,
          harness_window=True):
    background = plan.get("background_paths") or []
    all_fns = ({x for p in plan["traceable"].values() for x in p} |
               {x for row in background for x in row.get("traceable") or []})
    if harness_window:
        groups = [{"step": "HARNESS", "events": events(trace_text, cid, all_fns)}]
    else:
        groups = step_events(trace_text, cid, all_fns)
    scored = []
    for group in groups:
        observed = [x["function"] for x in group["events"]]
        first_stack = (group["events"][0].get("stack") or []) if group["events"] else []
        orders = {name: order_result(path, observed, first_stack)
                  for name, path in plan["traceable"].items()}
        scored.append((all(x["passed"] for x in orders.values()),
                       sum(len(x["matched"]) for x in orders.values()),
                       group, observed, orders))
    _ok, _score, chosen, observed, orders = max(
        scored, key=lambda x: (x[0], x[1]),
        default=(False, 0, {"step": None, "events": []}, [], {}))
    ev = chosen["events"]
    chosen_stack = (ev[0].get("stack") or []) if ev else []
    order_ok = bool(groups) and all(x["passed"] for x in orders.values())
    tp = plan.get("trigger_point") or {}
    line = measured_source_line(
        gcov, tp.get("file"), tp.get("line"),
        plan.get("trigger_function"), plan.get("function_locations") or {},
        plan.get("source_root"))
    line_ok = isinstance(line.get("count"), int) and line["count"] > 0
    overlap = None
    if set(orders) == {"path_a", "path_b"}:
        ranges = {}
        for name in orders:
            fs = set(plan["traceable"][name])
            times = [e["timestamp"] for e in ev if e["function"] in fs
                     and e["timestamp"] is not None]
            ranges[name] = [min(times), max(times)] if times else None
        overlap = bool(ranges["path_a"] and ranges["path_b"] and
                       max(ranges["path_a"][0], ranges["path_b"][0]) <=
                       min(ranges["path_a"][1], ranges["path_b"][1]))
    passed = bool(strong_signal or (order_ok and line_ok))
    gates = path_gate_results(plan, gcov, run or {}, trace_text, cid)
    background_rows = []
    for row in background:
        result = order_result(row.get("traceable") or [], observed, chosen_stack)
        background_rows.append({**row, "observed": result["passed"],
                                "order": result})
    return {"gate": "pass" if passed else "regenerate",
            "strong_signal": bool(strong_signal), "order_passed": order_ok,
            "line_passed": line_ok, "trigger_line": line,
            "orders": orders, "events": ev, "observed": observed,
            "attribution": {"mode": "harness" if chosen.get("step") == "HARNESS" else
                                     "step" if chosen.get("step") is not None else "missing",
                            "selected_step": chosen.get("step"),
                            "step_windows": len(groups)},
            "concurrency_overlap_observed": overlap,
            "path_gates": gates,
            "background_paths": background_rows,
            "untraceable": plan.get("untraceable") or [],
            "gate_why": ("gcov-kernel oops/BUG/hang is a strong signal" if strong_signal
                         else None if passed
                         else f"order={order_ok}, trigger_line={line.get('count')}")}


def dotted(data, path):
    cur = data
    path = re.sub(r"\[(\d+)\]", r".\1", str(path))
    for bit in path.split("."):
        if isinstance(cur, list) and bit.isdigit():
            cur = cur[int(bit)]
        elif isinstance(cur, dict) and bit in cur:
            cur = cur[bit]
        else:
            raise KeyError(path)
    return cur


_QUOTE_TRANS = str.maketrans({"‘": "'", "’": "'", "“": "'", "”": "'", '"': "'"})


def normalized_fact_value(value):
    if isinstance(value, str):
        return " ".join(value.translate(_QUOTE_TRANS).split())
    if isinstance(value, list):
        return [normalized_fact_value(item) for item in value]
    if isinstance(value, dict):
        return {key: normalized_fact_value(item) for key, item in value.items()}
    return value


def validate_decision(answer, card, bundle, source_root):
    errors = []
    immutable_trigger = dict(card.get("trigger_point") or {})
    immutable_trigger["function"] = (card.get("location") or {}).get("function")
    if answer.get("trigger_point") != immutable_trigger:
        errors.append("trigger_point differs from the immutable card")
    evidence = answer.get("evidence") or {}
    source_rows, fact_rows = evidence.get("source") or [], evidence.get("facts") or []
    root = pathlib.Path(source_root).resolve()
    for row in source_rows:
        p = (root / str(row.get("file") or "")).resolve()
        try:
            p.relative_to(root)
            lines = p.read_text(errors="replace").splitlines()
            actual = lines[int(row.get("line")) - 1]
            if actual.strip() != str(row.get("quote") or "").strip():
                errors.append(f"source quote does not match {row.get('file')}:{row.get('line')}")
        except Exception:
            errors.append(f"source citation cannot be read {row.get('file')}:{row.get('line')}")
    for row in fact_rows:
        try:
            actual = dotted(bundle, row.get("path"))
            claimed = json.loads(row.get("value_json"))
            if normalized_fact_value(actual) != normalized_fact_value(claimed):
                errors.append(f"bundle fact differs at {row.get('path')}")
        except Exception:
            errors.append(f"bundle fact or value_json is invalid at {row.get('path')}")
    action = answer.get("action")
    retry = answer.get("retry") or {}
    retry_kind = retry.get("kind") or ("gate" if retry.get("gate") else "none")
    gates = {x.get("number"): x for x in bundle.get("path_gates") or []}
    if action == "retry":
        if retry_kind == "harness_build":
            server = bundle.get("server") or {}
            if server.get("run") in (None, "", "ok") or server.get("steps"):
                errors.append("harness_build retry needs a pre-send server/build failure with no steps")
            if retry.get("gate") is not None:
                errors.append("harness_build retry must leave gate null")
        elif retry_kind == "gate":
            gate = gates.get(retry.get("gate"))
            if gate is None:
                errors.append("retry does not name a measured path gate")
            elif (bundle.get("first_failed_gate") or {}).get("number") is not None and \
                    retry.get("gate") != (bundle.get("first_failed_gate") or {}).get("number"):
                errors.append("retry gate differs from the machine first_failed_gate")
            elif retry.get("field") != (gate.get("sent_field") or
                                        (gate.get("controlled_by") or {}).get("field")):
                errors.append("retry field is not the named gate controller")
        else:
            errors.append("retry kind must be gate or harness_build")
        if not str(retry.get("field") or "").strip():
            errors.append("retry has no field to change")
        if not str(retry.get("value") or "").strip():
            errors.append("retry has no replacement field value")
    elif retry_kind != "none" or any((retry.get("gate"), retry.get("field"), retry.get("value"))):
        errors.append("discard must leave retry gate/field/value empty")
    if action == "discard" and not (source_rows or fact_rows):
        errors.append("discard has no cited evidence")
    if action == "discard":
        failed = bundle.get("first_failed_gate") or {}
        cited_source = any(row.get("file") == failed.get("file") and
                           row.get("line") == failed.get("line") and
                           str(row.get("quote") or "").strip() == str(failed.get("quote") or "").strip()
                           for row in source_rows)
        cited_count = any(row.get("path") in
                          ("first_failed_gate.condition_count", "first_failed_gate.reject_count")
                          for row in fact_rows)
        if failed and (not cited_source or not cited_count):
            errors.append("discard does not cite the first failed gate source and measured count")
    if action == "retry" and not str(answer.get("instruction") or "").strip():
        errors.append("retry has no concrete instruction")
    order_change = answer.get("expected_order") or {}
    changes_order = bool(order_change.get("change"))
    conc = bool(card.get("concurrency"))
    if changes_order and not source_rows:
        errors.append("an expected_order change needs source evidence")
    if changes_order:
        if conc and (order_change.get("path") or not order_change.get("path_a")
                     or not order_change.get("path_b")):
            errors.append("a concurrency order change needs path_a/path_b and an empty path")
        if not conc and (not order_change.get("path") or order_change.get("path_a")
                         or order_change.get("path_b")):
            errors.append("a non-concurrency order change needs path and empty path_a/path_b")
    elif any(order_change.get(k) for k in ("path", "path_a", "path_b")):
        errors.append("expected_order.change=false must carry empty paths")
    effective = ("retry" if action == "discard" and errors else
                 "invalid" if action == "retry" and errors else action)
    return {"valid": not errors, "errors": errors,
            "requested_action": action, "effective_action": effective,
            "instruction": answer.get("instruction") or
                           ("Discard evidence was rejected: " + "; ".join(errors))}


def source_excerpt(source_root, file, line, counts, radius=6):
    p = pathlib.Path(source_root) / str(file or "")
    try:
        lines = p.read_text(errors="replace").splitlines()
    except OSError:
        return []
    lo, hi = max(1, int(line) - radius), min(len(lines), int(line) + radius)
    return [{"line": n, "count": (counts or {}).get(str(n)), "text": lines[n - 1]}
            for n in range(lo, hi + 1)]


def function_excerpt(source_root, file, fn, counts):
    p = pathlib.Path(source_root) / str(file or "")
    try:
        lines = p.read_text(errors="replace").splitlines()
    except OSError:
        return []
    pat = re.compile(rf"\b{re.escape(str(fn or ''))}\s*\(")
    line = next((i for i, text in enumerate(lines, 1) if pat.search(text)), None)
    return source_excerpt(source_root, file, line, counts) if line else []


def _sent_gate_value(card, harness, seed, trace, gate):
    ctl = gate.get("controlled_by") or {}
    sketch = next((x for x in card.get("request_sketch") or []
                   if x.get("step") == ctl.get("step")), {})
    declared = next((x.get("value") for x in sketch.get("fields") or []
                     if x.get("field") == ctl.get("field")), None)
    i = gate.get("harness_step")
    args = (((seed.get("steps") or [])[i] or {}).get("args") or {}) \
        if isinstance(i, int) and i < len(seed.get("steps") or []) else {}
    field = str(gate.get("sent_field") or ctl.get("field") or "")
    if field == "@harness.fh":
        sent = trace.get("fh")
    elif field == "@harness.identity":
        sent = harness.get("identity")
    elif field == "@harness.auth":
        step = ((harness.get("steps") or [])[i] if isinstance(i, int) and
                i < len(harness.get("steps") or []) else {})
        sent = step.get("auth") or "sys"
    else:
        sent = next((v for p, v in args.items()
                     if p == field or p.endswith("." + field) or field.endswith("." + p)), None)
    return {"declared": declared, "sent": sent}


def _precondition_checks(card, harness, gate_rows, trace):
    by_gate = {x.get("number"): x for x in gate_rows}
    by_card_step = {x.get("card_step"): i for i, x in enumerate(harness.get("steps") or [])
                    if isinstance(x.get("card_step"), int)}
    responses = {x.get("i"): x for x in trace.get("steps") or []}
    out = []
    for row in card.get("preconditions") or []:
        check = str(row.get("check") or "")
        nums = [int(x) for x in re.findall(r"(?:path\s+)?gate\s+(\d+)", check, re.I)]
        cited_lines = {(file, int(line)) for file, line in re.findall(
            r"([A-Za-z0-9_./-]+\.[ch]):(\d+)", check)}
        nums += [int(g["number"]) for g in gate_rows
                 if (g.get("file"), g.get("line")) in cited_lines or
                    (g.get("file"), g.get("reject_line")) in cited_lines]
        nums = list(dict.fromkeys(nums))
        step_nums = [int(x) for x in re.findall(r"step\s+(\d+)", check, re.I)]
        verdicts = [by_gate[n].get("verdict") for n in nums if n in by_gate]
        step_rows = [responses.get(by_card_step.get(n)) for n in step_nums]
        step_matches = [_response_check(check, x) for x in step_rows if isinstance(x, dict)]
        status = ("failed" if any(x == "rejected" for x in verdicts) or
                              any(x is False for x in step_matches) else
                  "passed" if (verdicts or step_matches) and
                              all(x == "passed" for x in verdicts) and
                              all(x is True for x in step_matches) else
                  "observed" if trace.get("run") == "ok" and trace.get("drove_path") else
                  "unresolved")
        out.append({**row, "result": status, "gate_numbers": nums,
                    "step_numbers": step_nums, "step_responses": step_rows})
    return out


def _response_check(check, row):
    text = str(check or "").upper()
    wanted, _, unwanted = text.partition("RATHER THAN")
    statuses = " ".join(str(x).upper() for x in row.get("statuses") or [])
    names = {
        "RPC_GARBAGE_ARGS": "GARBAGE_ARGS",
        "RPC_PROG_UNAVAIL": "PROG_UNAVAIL",
        "RPC_PROC_UNAVAIL": "PROC_UNAVAIL",
        "RPC_SYSTEM_ERR": "SYSTEM_ERR",
        "RPC_SUCCESS": "SUCCESS",
        "AUTHENTICATION ERROR": "AUTH",
    }
    expected = [wire for name, wire in names.items() if name in wanted]
    forbidden = [wire for name, wire in names.items() if name in unwanted]
    if expected:
        return all(x in statuses for x in expected) and not any(x in statuses for x in forbidden)
    return row.get("match")


def _compact_server_steps(rows):
    grouped = {}
    for row in rows or []:
        key = tuple(row.get(k) for k in
                    ("i", "prog", "proc", "as", "conn", "expect_reply"))
        if key not in grouped:
            grouped[key] = {
                k: row.get(k) for k in
                ("i", "prog", "proc", "as", "conn", "expect_reply")
            }
            grouped[key].update({"executions": 0, "n_match": 0,
                                 "statuses": [], "anomalies": [],
                                 "match": True})
        out = grouped[key]
        out["executions"] += 1
        out["n_match"] += int(row.get("n_match") or 0)
        out["match"] = bool(out["match"] and row.get("match"))
        for name in ("statuses", "anomalies"):
            for value in row.get(name) or []:
                if value not in out[name]:
                    out[name].append(value)
    return list(grouped.values())


def _compact_measurement(reach):
    return {k: v for k, v in reach.items()
            if k not in ("events", "observed", "path_gates")}


def make_bundle(card, harness, reach, trace, gcov, source_root, previous=(), seed=None):
    orders = reach.get("orders") or {}
    bad = next((x for x in orders.values() if not x.get("passed")), {})
    tp = harness.get("trigger_point") or {}
    counts = ((gcov.get("line_counts") or {}).get(tp.get("file")) or {})
    files = gcov.get("files") or {}
    called = [(fn, int(info.get("calls") or 0), file)
              for file, funcs in files.items() for fn, info in (funcs or {}).items()
              if int(info.get("calls") or 0) > 0]
    miss_fn = bad.get("first_missing")
    miss_file = (next((file for file, funcs in files.items()
                       if miss_fn in (funcs or {})), None)
                 or (harness.get("expected_order_files") or {}).get(miss_fn))
    miss_counts = ((gcov.get("line_counts") or {}).get(miss_file) or {})
    flat_order = [fn for path in paths_of(harness.get("expected_order")).values() for fn in path]
    reached_fns = {fn for fn, calls, _file in called if calls > 0}
    deepest = next((fn for fn in reversed(flat_order) if fn in reached_fns), None)
    deepest_loc = (harness.get("expected_order_locations") or {}).get(deepest) or {}
    deepest_file = (next((file for file, funcs in files.items()
                          if deepest in (funcs or {})), None)
                    or deepest_loc.get("file"))
    deepest_lines = ((gcov.get("line_counts") or {}).get(deepest_file) or {})
    deepest_source = function_excerpt(source_root, deepest_file, deepest, deepest_lines)
    span = deepest_loc.get("line") or []
    if isinstance(span, list) and len(span) == 2:
        deepest_line = max((int(n) for n, count in deepest_lines.items()
                            if span[0] <= int(n) <= span[1]
                            and isinstance(count, int) and count > 0), default=None)
    else:
        deepest_line = max((row["line"] for row in deepest_source
                            if isinstance(row.get("count"), int) and row["count"] > 0),
                           default=None)
    gate_rows = []
    for gate in reach.get("path_gates") or []:
        gate_rows.append({**gate, "controlled_value": _sent_gate_value(
            card, harness, seed or {}, trace, gate)})
    first_gate = next((x for x in gate_rows if x.get("verdict") != "passed"), None)
    observed = reach.get("observed") or []
    matched_n = len(bad.get("matched") or [])
    return {
        "cand_id": harness.get("cand_id"),
        "precondition_checks": _precondition_checks(card, harness, gate_rows, trace),
        "first_failed_gate": first_gate,
        "mismatch": {"last_seen": bad.get("last_seen"),
                     "first_missing": bad.get("first_missing"),
                     "expected": next((p for p in paths_of(harness.get("expected_order")).values()
                                       if bad.get("first_missing") in p), []),
                     "actual_after_mismatch": observed[matched_n:matched_n + 12]},
        "trace_excerpt": (reach.get("events") or [])[-30:],
        "deepest_gcov": {"function": deepest, "file": deepest_file,
                         "line": deepest_line, "source": deepest_source},
        "trigger_source": source_excerpt(source_root, tp.get("file"), tp.get("line"), counts),
        "mismatch_source": function_excerpt(source_root, miss_file, miss_fn, miss_counts),
        "server": {"run": trace.get("run"), "why": trace.get("why"),
                   "steps": _compact_server_steps(trace.get("steps"))},
        "path_gates": gate_rows,
        "measurement": _compact_measurement(reach),
        "previous_mismatches": list(previous),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("plan")
    p.add_argument("harness"); p.add_argument("available"); p.add_argument("symbols"); p.add_argument("out")
    p.add_argument("--source")
    p = sp.add_parser("judge")
    p.add_argument("plan"); p.add_argument("trace"); p.add_argument("gcov"); p.add_argument("cid"); p.add_argument("out")
    p.add_argument("--strong-signal", action="store_true")
    p.add_argument("--harness-window", action="store_true", default=True)
    p.add_argument("--step-window", action="store_false", dest="harness_window")
    a = ap.parse_args(argv)
    if a.cmd == "plan":
        h = json.load(open(a.harness))
        av = pathlib.Path(a.available).read_text(errors="replace").split()
        sy = [x.split()[2] for x in pathlib.Path(a.symbols).read_text(errors="replace").splitlines()
              if len(x.split()) >= 3]
        out = make_plan(h, av, sy, a.source)
    else:
        plan = json.load(open(a.plan)); gcov = json.load(open(a.gcov))
        runp = pathlib.Path(a.trace).parent.parent / "run" / f"{a.cid}.json"
        run = json.loads(runp.read_text()) if runp.is_file() else {}
        out = judge(plan, pathlib.Path(a.trace).read_text(errors="replace"), gcov,
                    a.cid, a.strong_signal, run, a.harness_window)
    pathlib.Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n")


if __name__ == "__main__":
    main()
