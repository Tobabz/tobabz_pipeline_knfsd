#!/usr/bin/env python3
import json
import copy
import importlib.util
import os
import pathlib
import re
import sys
import subprocess
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_pspec = importlib.util.spec_from_file_location(
    "_s2_build_provenance", pathlib.Path(__file__).resolve().parent / "provenance.py")
PROV = importlib.util.module_from_spec(_pspec)
_pspec.loader.exec_module(PROV)
import control_oracle as CONTROL
import leak_oracle as LEAK
import no_oracle as NOOR
import seed as S
import xdr
from gen_prompts import LAB

HERE = pathlib.Path(__file__).resolve().parent
S2 = HERE.parent
PREP = pathlib.Path(os.environ.get("PREP", S2.parent / "0_Pipeline_Preparation"))
SURFACE = PREP / "surface.jsonl"
ASYNC = PREP / "async_entry.json"
SOURCE = PREP / (os.environ.get("KERNEL_SRC") or "work/src/linux-7.4-rc4")
sys.path.insert(0, str(S2.parent / "1_LLM_With_Static_Analyzer/bin"))
import cfuncs
sys.path.insert(0, str(PREP / "bin"))
import scopelib
DEFERRED_WAIT = int((LAB.get("capabilities") or {}).get("callback_soft_timeout_s") or 0)

BOOL = {"true": True, "false": False, "1": True, "0": False}

CHAIN_NOISE = ("(", "[")


def load_surface():
    if not SURFACE.exists():
        return {}, []
    byfn, rows = {}, []
    for l in SURFACE.read_text().splitlines():
        if not l.strip():
            continue
        r = json.loads(l)
        rows.append(r)
        byfn.setdefault(r["fn"], r["file"])
    return byfn, rows


def chain_funcs(h):
    out = []
    for st in h.get("trigger") or []:
        for seg in (st.get("path") or "").split("->"):
            name = seg.strip()
            for c in CHAIN_NOISE:
                name = name.split(c)[0].strip()
            name = name.split()[0] if name else ""
            if name and name not in out:
                out.append(name)
    return out


def fn_at(rows, f, line):
    for r in rows:
        if r.get("file") != f:
            continue
        ln = r.get("line")
        if isinstance(ln, list) and len(ln) == 2 and ln[0] <= line <= ln[1]:
            return r["fn"]
    return None


_SOURCE_RANGES = {}
_SOURCE_INDEX = {}


def _source_ranges(source_root, rel):
    key = (str(pathlib.Path(source_root).resolve()), str(rel))
    if key in _SOURCE_RANGES:
        return _SOURCE_RANGES[key]
    root = pathlib.Path(source_root).resolve()
    path = (root / str(rel)).resolve()
    try:
        path.relative_to(root)
    except ValueError:
        return []
    if not path.is_file():
        return []
    got = cfuncs.scan(path.read_text(encoding="utf-8", errors="replace"))
    _SOURCE_RANGES[key] = got
    return got


def source_fn_at(source_root, rel, line):
    if not rel or not isinstance(line, int):
        return None
    for fn, start, end in _source_ranges(source_root, rel):
        if start <= line <= end:
            return fn
    return None


def _scope_source_files(source_root):
    root = pathlib.Path(source_root).resolve()
    key = str(root)
    if key in _SOURCE_INDEX:
        return _SOURCE_INDEX[key]
    if root == SOURCE.resolve() and (PREP / "scope.json").is_file():
        files = [str(rel) for rel in scopelib.matched_files(PREP, root)
                 if scopelib.ok(PREP, rel)]
    else:
        files = [str(path.relative_to(root)) for path in root.rglob("*")
                 if path.is_file() and path.suffix in (".c", ".h")]
    _SOURCE_INDEX[key] = files
    return files


def source_file_for_fn(source_root, fn, hints=()):
    if not fn:
        return None
    files = list(dict.fromkeys([str(h) for h in hints if h]
                               + _scope_source_files(source_root)))
    for rel in files:
        if any(name == fn for name, _start, _end in _source_ranges(source_root, rel)):
            return rel
    return None


def load_async():
    if (LAB.get("capabilities") or {}).get("callback_listener"):
        return {}
    if not ASYNC.exists():
        print(f"  warning: {ASYNC} is missing - targets that cannot be driven are not told apart. "
              f"Run 0_/bin/09_async_entry.sh", file=sys.stderr)
        return {}
    return json.loads(ASYNC.read_text()).get("functions") or {}


def reach_targets(h, byfn, rows, undriv=None, source_root=SOURCE):
    undriv = undriv or {}

    def mk(d):
        u = undriv.get(d["fn"])
        if u:
            d["drivable"] = False
            d["why_not"] = (f"it is only entered from an RPC completion callback ({'·'.join(u['as'])}). "
                            "A server-side callback is a soft RPC, so it completes after the timeout "
                            "even with no listener (fs/lockd/host.c:495-501), but S0 never "
                            "observed this function run - "
                            "it meets every criterion of async_entry.json")
            d["deferred_wait_s"] = DEFERRED_WAIT
        return d

    out, seen = [], set()
    loc = h.get("location") or {}
    lf = fn_at(rows, loc.get("file"), loc.get("line")) if loc.get("line") else None
    from_source = False
    if not lf and loc.get("file") and isinstance(loc.get("line"), int):
        lf = source_fn_at(source_root, loc.get("file"), loc.get("line"))
        from_source = bool(lf)
    if lf:
        out.append(mk({"fn": lf, "file": loc["file"], "why": "location",
                       **({"note": "not in the S0 map"} if from_source else {})}))
        seen.add(lf)
    for fn in chain_funcs(h):
        if fn in seen:
            continue
        f = byfn.get(fn)
        if f is None:
            f = source_file_for_fn(source_root, fn, hints=(loc.get("file"),))
            out.append(mk({"fn": fn, "file": f, "why": "trigger_path",
                           "note": ("not in the S0 map" if f else
                                    "it is not in the S0 map or the scoped source files")}))
        else:
            out.append(mk({"fn": fn, "file": f, "why": "trigger_path"}))
        seen.add(fn)
    return out


def _subsequence(need, got):
    it = iter(got)
    return all(any(x == y for y in it) for x in need)


def _order_value(spec, concurrent):
    if concurrent:
        if not isinstance(spec, dict):
            raise S.Bad("a concurrency card needs expected_order.path_a and path_b")
        if spec.get("path"):
            raise S.Bad("a concurrency card must leave expected_order.path empty")
        return {"path_a": list(spec.get("path_a") or []),
                "path_b": list(spec.get("path_b") or [])}
    if isinstance(spec, list):
        return list(spec)
    if not isinstance(spec, dict):
        raise S.Bad("expected_order is not an object")
    if spec.get("path_a") or spec.get("path_b"):
        raise S.Bad("a non-concurrency card must leave expected_order.path_a/path_b empty")
    return list(spec.get("path") or [])


def checked_order(rec, generated, approved=None):
    card = rec.get("card") or {}
    hyp = rec.get("hypothesis") or {}
    trigger = dict(card.get("trigger_point") or hyp.get("trigger_point") or {})
    loc = card.get("location") or hyp.get("location") or {}
    if not trigger:
        trigger = {"file": loc.get("file"), "line": loc.get("line"),
                   "condition": hyp.get("missing_check") or "legacy candidate",
                   "quote": "legacy candidate"}
    trigger["function"] = loc.get("function")
    if generated.get("trigger_point") != trigger:
        raise S.Bad("trigger_point differs from the immutable S1 card")

    conc = card.get("concurrency")
    want = _order_value(generated.get("expected_order"), bool(conc))
    if approved is not None:
        approved = _order_value(approved, bool(conc))
        if want != approved:
            raise S.Bad("expected_order differs from the machine-validated S3 judge correction")
        return trigger, want
    card_path = list((card.get("entry") or {}).get("call_path") or chain_funcs(hyp))
    if conc:
        for key in ("path_a", "path_b"):
            got = list(want.get(key) or [])
            base = list(conc.get(key) or [])
            if not got or not _subsequence(base, got):
                raise S.Bad(f"expected_order.{key} removes or reorders the immutable S1 path")
    else:
        if not want:
            raise S.Bad("expected_order is empty")
        if card_path and not _subsequence(card_path, want):
            raise S.Bad("expected_order removes or reorders the immutable S1 entry.call_path")
    return trigger, want


def _field_path_matches(path, field):
    path, field = str(path or ""), str(field or "")
    return path == field or path.endswith("." + field) or field.endswith("." + path)


def _flatten_seed_args(args):
    out = {}

    def walk(path, value):
        out[path] = value
        if isinstance(value, dict):
            for key, child in value.items():
                walk(f"{path}.{key}", child)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(f"{path}[{index}]", child)

    for path, value in (args or {}).items():
        walk(str(path), value)
    return out


def _gate_parts(value):
    return [part.strip() for part in str(value or "").split("/") if part.strip()]


def _bundled_gate_value(step, args, controller, mapped, T=None, R=None):
    ctl, field = _norm_gate_field(controller), _norm_gate_field(mapped)
    if mapped in ("@harness.fh", "@harness.auth", "@harness.identity"):
        return True, mapped, mapped, "runner-filled"
    length_key = _wire_length_key(field) or _wire_length_key(ctl)
    if length_key:
        value = (step.get("wire") or {}).get(length_key)
        return value is not None, value, f"@step.wire.{length_key}", "step-field"
    if ctl in ("rpc.program", "program") or field in ("prog", "rpc.program"):
        value = step.get("prog")
        return bool(value), value, "@step.prog", "step-field"
    if ctl in ("rpc.program_version", "program_version", "rpc.version", "version") or \
            field in ("program_version", "rpc.program_version", "version"):
        prog = str(step.get("prog") or "")
        value = "4" if prog.startswith("nfs4") else "".join(c for c in prog if c.isdigit())
        return bool(value), value, "@step.prog", "step-field"
    if ctl in ("rpc.procedure", "procedure") or field in ("proc", "rpc.procedure"):
        value = step.get("proc")
        return bool(value), value, "@step.proc", "step-field"
    if ctl.endswith("minorversion") or field.endswith("minorversion"):
        prog = str(step.get("prog") or "")
        value = S.nfs4_minor(prog) if prog.startswith("nfs4") else None
        return value is not None, value, "@step.prog", "step-field"
    if field in ("auth", "@harness.auth") and _auth_semantic(ctl):
        value = _auth_value(step)
        return bool(value), value, "@step.auth", "step-field"
    runner = _runner_gate_value(T, R, step, mapped, controller)
    if runner is not None:
        value, encoded_by, _role = runner
        return value is not None, value, encoded_by, "runner-filled"
    flat = _flatten_seed_args(args)
    hit = next(((path, value) for path, value in flat.items()
                if _field_path_matches(path, mapped)), None)
    return ((True, hit[1], hit[0], "encoded") if hit is not None
            else (False, None, mapped, "encoded"))


def _builder_gate_context(step_index, fields, dropped_fields, builder_fixes):
    fields = [str(x) for x in fields if str(x or "").strip()]
    details = []
    for row in dropped_fields or []:
        if row.get("step") != f"steps[{step_index}]":
            continue
        dropped = str(row.get("field") or "")
        if not any(_field_path_matches(dropped, field) or
                   dropped.startswith(field + ".") or field.startswith(dropped + ".")
                   for field in fields):
            continue
        accepted = ", ".join(row.get("accepted") or []) or "<none>"
        details.append(
            f"builder dropped field {dropped!r}: {row.get('reason')}; "
            f"accepted fields for that op: {accepted}")
    prefix = f"steps[{step_index}]:"
    for fix in builder_fixes or []:
        if str(fix).startswith(prefix) and any(word in str(fix).lower()
                                                    for word in ("dropped", "normalised")):
            details.append(f"builder fix: {fix}")
    return ("; " + " | ".join(dict.fromkeys(details))) if details else ""


def _norm_gate_field(field):
    field = str(field or "").strip().lower().replace("-", "_")
    return field[2:] if field.startswith("a.") else field


def _header_language_missing(field):
    field = _norm_gate_field(field)
    if field in ("rpc.gss.version", "rpc.gss.sequence"):
        return "RPCSEC_GSS version/sequence"
    if field.startswith("rpcsec_gss.") or field.startswith("rpc.gss."):
        return "RPCSEC_GSS header field"
    return ""


def _wire_length_key(field):
    name = _norm_gate_field(field).replace(" ", "_").replace(".", "_")
    if name.startswith("wire_"):
        name = name[len("wire_"):]
    if "record_marker" in name or "fragment_length" in name or \
            name.endswith(("record_words", "record_length", "message_length")):
        return "record_length"
    if ("credential" in name or "cred" in name) and \
            name.endswith(("length", "body_len", "body_length")):
        return "credential_length"
    if "verifier" in name and \
            name.endswith(("length", "body_len", "body_length")):
        return "verifier_length"
    return None


def normalize_proc_label(value):
    return re.sub(r"\s*\([0-9]+\)\s*$", "", str(value or "").strip())


def _proc_matches(want, got):
    want = normalize_proc_label(want).upper()
    got = normalize_proc_label(got).upper()
    return want == got or got.endswith("_" + want) or want.endswith("_" + got)


def _auth_value(step):
    auth = str(step.get("auth") or "sys").strip().lower()
    return {"sys": "AUTH_SYS", "null": "AUTH_NULL",
            "gss_init": "RPC_AUTH_GSS", "tls": "AUTH_TLS"}.get(auth, auth.upper())


def _auth_semantic(field):
    field = _norm_gate_field(field).replace(" ", ".")
    return (any(x in field for x in (
        "auth", "verifier", "credential", ".cred", "rpcsec_gss", "transport.security"))
            or field.startswith("gc_"))


def _declared_ops(step):
    text = " ".join(str(step.get(k) or "") for k in ("op", "procedure"))
    return re.findall(r"\bOP_[A-Z0-9_]+\b", text.upper())


def missing_declared_ops(card_step, generated_step):
    actual = {str((row or {}).get("op") or "").upper()
              for row in generated_step.get("ops") or []}
    return [op for op in _declared_ops(card_step) if op not in actual]


def _runner_op_role(R, op, path):
    roles = (R.get("ops") or {}).get(op) or {}
    role = roles.get(path)
    if role is None:
        nested = {value for key, value in roles.items()
                  if key.startswith(path + ".")}
        if not nested and path == "sessionid":
            nested = {value for key, value in roles.items()
                      if key.endswith("sessionid")}
        if nested and nested <= S.HARNESS_FILLS:
            role = sorted(nested)[0]
    return role


def _runner_gate_value(T, R, step, field, controller):
    ctl = _norm_gate_field(controller).replace(" ", ".")
    if ctl in ("auth_sys.uid", "auth_unix.uid", "rpc.auth_sys.uid"):
        return LAB.get("uid"), "@runner.auth_sys.uid", "AUTH_SYS uid"
    mapped = _norm_gate_field(field).replace(" ", ".")
    action = str(step.get("action") or "").lower()
    if ctl in ("rpc.security", "rpc.auth", "auth"):
        auth = str(step.get("auth") or "").upper()
        return (auth or "AUTH_SYS"), "@runner.auth", "default RPC auth"
    if ctl == "gss.version" or ctl.endswith(".gc_v") or mapped == \
            "gss.version" or mapped.endswith(".gc_v"):
        return 1, "@runner.gss.version", "RPCSEC_GSS version"
    if ctl in ("transport.connection", "connection"):
        if action in ("open", "close", "reset", "reconnect"):
            return action, "@step.action", "transport action"
    if ctl in ("rpc.record", "record.marking") or mapped in (
            "rpc.record", "record.marking"):
        return "RPC record marking", "@runner.record_marking", "record marking"
    if T is None or R is None:
        return None
    try:
        prog, proc = step.get("prog"), step.get("proc")
        if step.get("ops") and str(field).startswith("ops["):
            j = int(str(field).split("]", 1)[0][len("ops["):])
            pth = str(field).split("]", 1)[1].lstrip(".")
            role = _runner_op_role(R, step["ops"][j].get("op"), pth)
        else:
            role = S.role_of(R, prog, proc, field, T)
    except (S.Bad, xdr.XdrError, ValueError, IndexError, AttributeError):
        return None
    if role not in S.HARNESS_FILLS:
        return None
    return f"{role} generated by runner", f"@runner.{field}", role


def _sketch_mentions(actual, declared):
    text = str(declared or "").upper().replace("-", "_")
    if actual == "RPCV2":
        return bool(re.search(r"(?:^|[^0-9])2(?:[^0-9]|$)", text)) or \
            "RPCV2" in text or "RPC_VERSION" in text
    aliases = {
        "CALL": ("CALL",),
        "AUTH_SYS": ("AUTH_SYS", "AUTH_UNIX"),
        "AUTH_NULL": ("AUTH_NULL",),
        "RPC_AUTH_GSS": ("RPC_AUTH_GSS", "RPCSEC_GSS"),
        "AUTH_TLS": ("AUTH_TLS",),
    }
    return any(token in text for token in aliases.get(str(actual), (str(actual),)))


_COMPOUND_OPS_FIELD = re.compile(
    r"^(?:compound\.)?(?:ops|operations)(?:\[([0-9]+)\])?(?:\.(op|opnum|body_hex))?$")
_NAMED_OP_FIELD = re.compile(
    r"^(?:compound\.)?ops\[(OP_[A-Z0-9_]+)\](.*)$", re.IGNORECASE)


def _resolve_named_op_field(step, field):
    match = _NAMED_OP_FIELD.fullmatch(str(field or "").strip())
    if not match:
        return False, field
    name = match.group(1).upper()
    for index, row in enumerate(step.get("ops") or []):
        if str((row or {}).get("op") or "").upper() == name:
            return True, f"ops[{index}]{match.group(2)}"
    return True, None


def _step_ops_value(step, *fields):
    for field in fields:
        match = _COMPOUND_OPS_FIELD.fullmatch(_norm_gate_field(field))
        if not match:
            continue
        ops = step.get("ops")
        if not isinstance(ops, list) or not ops:
            return True, None
        if match.group(1) is None:
            return True, ops
        index = int(match.group(1))
        if index >= len(ops):
            return True, None
        row = ops[index]
        if not isinstance(row, dict):
            return True, row
        member = match.group(2)
        if member:
            return True, row.get(member)
        return True, row.get("op", row.get("opnum"))
    return False, None


def checked_path_gates(card, generated_steps, seed_steps, bindings_out=None,
                       T=None, R=None, generated_indexes=None,
                       dropped_fields=None, builder_fixes=None):
    rows = list(card.get("request_sketch") or [])
    sketch = {int(row["step"]): row for row in rows
              if isinstance(row.get("step"), int)}
    indexes = generated_indexes if generated_indexes is not None else list(range(len(rows)))
    step_index = {int(row["step"]): indexes[i] for i, row in enumerate(rows)
                  if isinstance(row.get("step"), int)}
    gates = list(card.get("path_gates") or [])
    bindings = []
    for no, gate in enumerate(gates, 1):
        ctl = gate.get("controlled_by") or {}
        step_no, field = ctl.get("step"), str(ctl.get("field") or "")
        if step_no not in step_index:
            raise S.Bad(f"path_gates[{no}] controls an unknown request_sketch step {step_no}")
        i = step_index[step_no]
        declared = {int(x) for x in generated_steps[i].get("passes") or []}
        if no not in declared:
            raise S.Bad(f"steps[{i}].passes omits path gate {no}")
        sf = next((x for x in sketch[step_no].get("fields") or []
                   if str(x.get("field") or "") == field), None)
        if sf is None:
            raise S.Bad(f"path_gates[{no}] controller {step_no}:{field!r} is not in the S1 sketch")
        args = seed_steps[i].get("args") or {}
        mappings = {int(x.get("gate")): str(x.get("field") or "")
                    for x in generated_steps[i].get("gate_fields") or []
                    if isinstance(x.get("gate"), int)}
        wire_field = mappings.get(no) or field
        controller_parts = _gate_parts(field)
        mapped_parts = _gate_parts(wire_field)
        if len(controller_parts) > 1 or len(mapped_parts) > 1:
            if not mapped_parts:
                mapped_parts = controller_parts
            resolved_parts = []
            missing_parts = []
            values = {}
            encodings = {}
            statuses = []
            for part_index, mapped_part in enumerate(mapped_parts):
                ctl_part = (controller_parts[part_index]
                            if part_index < len(controller_parts) else mapped_part)
                named, resolved_part = _resolve_named_op_field(
                    generated_steps[i], mapped_part)
                if named and resolved_part is None:
                    missing_parts.append(mapped_part)
                    continue
                mapped_part = resolved_part if named else mapped_part
                present, value, encoded_by, part_status = _bundled_gate_value(
                    generated_steps[i], args, ctl_part, mapped_part, T, R)
                resolved_parts.append(mapped_part)
                if not present:
                    missing_parts.append(mapped_part)
                    continue
                values[ctl_part] = value
                encodings[ctl_part] = encoded_by
                statuses.append(part_status)
            if missing_parts:
                context = _builder_gate_context(
                    i, mapped_parts + controller_parts, dropped_fields, builder_fixes)
                raise S.Bad(
                    f"steps[{i}] does not encode path gate {no}; missing controller parts "
                    f"{missing_parts!r} from {field!r} (mapped XDR paths {mapped_parts!r})"
                    + context)
            bindings.append({
                "gate": no, "step": step_no, "controller": field,
                "encoded_by": encodings, "value": values,
                "status": "runner-filled" if statuses and
                          all(s == "runner-filled" for s in statuses) else "encoded",
            })
            continue
        named_op, resolved = _resolve_named_op_field(generated_steps[i], wire_field)
        if named_op and resolved is None:
            raise S.Bad(f"steps[{i}] path gate {no} names an operation absent from the step: "
                        f"{wire_field!r}")
        if named_op:
            wire_field = resolved
        controller = _norm_gate_field(field)
        mapped = _norm_gate_field(wire_field)
        missing = _header_language_missing(controller) or _header_language_missing(mapped)
        status = "encoded"
        action = generated_steps[i].get("action")
        step_ops_field, step_ops_value = _step_ops_value(
            generated_steps[i], mapped, controller)
        length_key = _wire_length_key(mapped) or _wire_length_key(controller)
        callback_record = {
            "record.encoding": "well-formed RPC-over-TCP reply record",
            "record.last_fragment": True,
            "record.payload_length": "at least 24 bytes",
        }
        if length_key:
            got = (generated_steps[i].get("wire") or {}).get(length_key)
            wire_field, status = f"@step.wire.{length_key}", "step-field"
        elif action == "await_callback" and controller in callback_record:
            got = callback_record[controller]
            wire_field, status = f"@runner.{controller}", "runner-filled"
        elif missing:
            got = None
            status = "harness language missing"
        elif (controller in ("rpc.message_type", "rpc.direction")
              or controller.endswith(".direction") or mapped in ("direction", "message_type")):
            got = "REPLY" if action == "await_callback" else "CALL"
            wire_field, status = "@runner.rpc_message_type", "runner-filled"
            if not _sketch_mentions(got, sf.get("value")):
                raise S.Bad(f"path_gates[{no}] S1 sketch does not require RPC {got}")
        elif controller in ("rpc.rpcvers", "rpc.version"):
            got, wire_field, status = "RPCV2", "@runner.rpc_version", "runner-filled"
        elif controller in ("rpc.program", "program") or mapped in ("prog", "rpc.program"):
            got, wire_field, status = generated_steps[i].get("prog"), "@step.prog", "step-field"
            if not got or not card_program_matches(sketch[step_no].get("program"),
                                                   sketch[step_no].get("version"), got):
                raise S.Bad(f"path_gates[{no}] step program {got!r} disagrees with the S1 sketch")
        elif controller in ("rpc.program_version", "program_version"):
            prog = str(generated_steps[i].get("prog") or "")
            got = "4" if prog.startswith("nfs4") else "".join(c for c in prog if c.isdigit())
            wire_field, status = "@step.prog", "step-field"
            if not got or got != str(sketch[step_no].get("version") or "").split(".", 1)[0]:
                raise S.Bad(f"path_gates[{no}] step program version {got!r} disagrees with the S1 sketch")
        elif controller.endswith("minorversion") or mapped.endswith("minorversion"):
            prog = str(generated_steps[i].get("prog") or "")
            got = S.nfs4_minor(prog)
            wire_field, status = "@step.prog", "step-field"
            declared = str(sketch[step_no].get("version") or "")
            want = declared.split(".", 1)[1] if declared.startswith("4.") else str(sf.get("value") or "")
            if not prog.startswith("nfs4") or (want and str(got) != want):
                raise S.Bad(f"path_gates[{no}] minorversion {got!r} disagrees with the S1 sketch")
        elif controller in ("rpc.procedure", "procedure") or mapped in ("proc", "rpc.procedure"):
            got, wire_field, status = generated_steps[i].get("proc"), "@step.proc", "step-field"
            if not got or not _proc_matches(sketch[step_no].get("procedure"), got):
                raise S.Bad(f"path_gates[{no}] step procedure {got!r} disagrees with the S1 sketch")
        elif ("credential" in controller and "flavor" in controller) or \
                controller.endswith("auth_flavor"):
            got, wire_field, status = _auth_value(generated_steps[i]), "@step.auth", "step-field"
            if not _sketch_mentions(got, sf.get("value")):
                raise S.Bad(f"path_gates[{no}] step credential {got!r} disagrees with the S1 sketch")
        elif controller.endswith("verifier.flavor"):
            got, wire_field, status = _auth_value(generated_steps[i]), "@step.auth", "step-field"
            if not _sketch_mentions(got, sf.get("value")):
                raise S.Bad(f"path_gates[{no}] step verifier {got!r} disagrees with the S1 sketch")
        elif controller == "rpc.verifier":
            got, wire_field, status = "AUTH_NULL verifier", "@runner.rpc_verifier", "runner-filled"
            if "AUTH_NULL" not in str(sf.get("value") or "").upper():
                raise S.Bad(f"path_gates[{no}] runner verifier disagrees with the S1 sketch")
        elif (controller in ("rpc.header", "rpc.call_header", "rpc_call_header")
              or controller.endswith(".call_header") or mapped == "call_header"):
            got, wire_field, status = "CALL header", "@runner.rpc_header", "runner-filled"
        elif controller == "rpc.xid":
            got, wire_field, status = "generated XID", "@runner.xid", "runner-filled"
        elif mapped in ("gss_token", "overlap", "conn", "repeat") or \
                mapped.endswith(".gss_token"):
            step_field = "gss_token" if mapped.endswith(".gss_token") else mapped
            got = generated_steps[i].get(step_field)
            wire_field, status = f"@step.{step_field}", "step-field"
            if step_field == "gss_token" and got == "" and \
                    "empty" in str(sf.get("value") or "").lower():
                got = "<empty>"
            elif got in (None, ""):
                got = None
        elif mapped in ("auth", "@harness.auth") and _auth_semantic(controller):
            got, wire_field, status = _auth_value(generated_steps[i]), "@step.auth", "step-field"
        elif wire_field in ("@harness.fh", "@harness.auth", "@harness.identity"):
            got = wire_field
        elif step_ops_field:
            got = step_ops_value
            wire_field, status = "@step.ops", "step-field"
        elif (runner_owned := _runner_gate_value(
                T, R, generated_steps[i], wire_field, controller)) is not None:
            got, wire_field, role = runner_owned
            status = "runner-filled"
            declared_value = str(sf.get("value") or "").lower()
            actual_value = str(got).lower()
            mismatch = False
            if actual_value == "auth_sys":
                mismatch = any(x in declared_value for x in
                               ("auth_null", "rpc_auth_gss", "rpcsec_gss"))
            elif actual_value == "1":
                versions = re.findall(r"(?:version|gc_v)\s*(?:=|is)?\s*([0-9]+)",
                                      declared_value)
                mismatch = bool(versions and any(x != "1" for x in versions))
            elif actual_value == "open":
                mismatch = any(x in declared_value for x in
                               ("close", "reset", "disconnect"))
            if mismatch:
                raise S.Bad(f"path_gates[{no}] runner value {got!r} "
                            "disagrees with the S1 sketch")
        elif wire_field.startswith("@harness."):
            raise S.Bad(f"steps[{i}] maps path gate {no} to unknown harness field {wire_field!r}")
        else:
            flat_args = _flatten_seed_args(args)
            got = next((v for p, v in flat_args.items()
                        if _field_path_matches(p, wire_field)), None)
        if got is None and not missing:
            context = _builder_gate_context(
                i, [field, wire_field], dropped_fields, builder_fixes)
            raise S.Bad(f"steps[{i}] does not encode path gate {no} controller field "
                        f"{field!r} (mapped XDR path {wire_field!r})" + context)
        bindings.append({"gate": no, "step": step_no, "controller": field,
                         "encoded_by": wire_field, "value": got, "status": status,
                         **({"missing": missing} if missing else {})})
    valid = set(range(1, len(gates) + 1))
    extra = sorted({int(x) for step in generated_steps for x in step.get("passes") or []} - valid)
    if extra:
        raise S.Bad(f"steps.passes names unknown path gates {extra}")
    for i, step in enumerate(generated_steps):
        mapped = [int(x.get("gate")) for x in step.get("gate_fields") or []
                  if isinstance(x.get("gate"), int)]
        if len(mapped) != len(set(mapped)):
            raise S.Bad(f"steps[{i}].gate_fields repeats a gate")
        if set(mapped) - set(step.get("passes") or []):
            raise S.Bad(f"steps[{i}].gate_fields maps a gate not listed in passes")
    if bindings_out is not None:
        bindings_out.extend(bindings)
    return gates


def normalize_program_alias(prog, step=None):
    prog = re.sub(r"\s*\([^)]*\)\s*$", "", str(prog or "").strip()).lower()
    key = prog.replace("-", "_")
    if key in ("nfs_cb", "nfs4_cb"):
        return "nfs4-cb"
    if key in ("nfsacl", "nfsacl3"):
        return "nfsacl3"
    if key == "mount":
        return "mount3"
    if key == "nfs":
        return "nfs3"
    if key != "nfs4":
        return prog
    minor = 0
    for row in (step or {}).get("args") or []:
        if _norm_gate_field(row.get("path")) == "minorversion":
            try:
                minor = int(row.get("value"))
            except (TypeError, ValueError):
                minor = 0
            break
    return f"nfs4.{minor}" if minor in (0, 1, 2) else "nfs4.0"


def unavailable_programs(generated):
    return sorted({str(step.get("prog") or "").strip().lower()
                   for block in ("steps", "teardown", "contend")
                   for step in (generated.get(block) or [])
                   if str(step.get("prog") or "").strip().lower() == "rpcbind"})


def harness_language_gap(rec, generated, failure=""):
    text = json.dumps({"card": rec.get("card"),
                       "why": (generated.get("oracle") or {}).get("why"),
                       "no_oracle": (generated.get("oracle") or {}).get("no_oracle_why"),
                       "build_failure": failure},
                      ensure_ascii=False).lower()
    known = (
        (("raw rpc", "raw envelope", "whole rpc"),
         "raw RPC envelope bytes cannot be supplied by the harness language"),
    )
    for needles, why in known:
        if any(n in text for n in needles):
            return why
    if any(n in text for n in ("cannot express", "not expressible", "harness language",
                               "cannot encode")):
        why = str((generated.get("oracle") or {}).get("why") or "").strip()
        return why[:400] or "the requested wire shape is not expressible by the harness language"
    return ""


def coerce(T, prog, proc, path, raw):
    paths = T.arg_paths(prog, proc)
    if path not in paths:
        raise S.Bad(f"{prog} {proc}: the field {path!r} is not in the table")
    return coerce_spec(T, prog, proc, path, paths[path], raw)



def wire_u32(raw, where):
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise S.Bad(f"{where}: a 32-bit integer is needed ({raw!r})")
    try:
        value = int(raw, 0) if isinstance(raw, str) else raw
    except ValueError:
        raise S.Bad(f"{where}: a 32-bit integer is needed ({raw!r})")
    if not 0 <= value <= 0xffffffff:
        raise S.Bad(f"{where}: {raw!r} does not fit in 32 bits")
    return value

def const_int(T, raw):
    tot, got = 0, False
    for part in str(raw).replace("+", "|").split("|"):
        nm = part.strip()
        if not nm:
            continue
        v = T.constants.get(nm)
        if v is None:
            for e in T.enums.values():
                if nm in (e.get("values") or {}):
                    v = e["values"][nm]
                    break
        if v is None:
            if nm.startswith("NFS4_SHARE_"):
                v = T.constants.get(
                    "OPEN4_SHARE_" + nm[len("NFS4_SHARE_"):])
        if v is None:
            return None
        tot |= int(v)
        got = True
    return tot if got else None


def coerce_spec(T, prog, proc, path, spec, raw):
    k = spec["kind"]
    if isinstance(raw, str) and raw.startswith("$"):
        return raw
    if k in ("string", "varopaque", "vararray") and isinstance(raw, dict) \
            and "declared_length" in raw:
        if set(raw) != {"data", "declared_length"}:
            raise S.Bad(
                f"{prog} {proc} {path}: a length override needs only data and declared_length")
        return {
            "data": coerce_spec(T, prog, proc, path, spec, raw["data"]),
            "declared_length": wire_u32(
                raw["declared_length"], f"{prog} {proc} {path}.declared_length"),
        }
    if k == "enum":
        if isinstance(raw, int) and not isinstance(raw, bool):
            return wire_u32(raw, f"{prog} {proc} {path}")
        if isinstance(raw, str):
            try:
                return wire_u32(raw.strip(), f"{prog} {proc} {path}")
            except S.Bad:
                pass
        domain = spec.get("domain") or {}
        if raw in domain or raw in domain.values():
            return raw
        text = str(raw).strip().upper()
        candidates = [name for name in domain
                      if name == text or name.endswith("_" + text)
                      or text.endswith("_" + name)
                      or name == text + "4" or text == "NFS4_" + name]
        if len(candidates) == 1:
            return candidates[0]
        raise S.Bad(f"{prog} {proc} {path}: {raw!r} is not one of {sorted(domain)}")
    if k == "builtin":
        if spec.get("type") == "bool":
            v = str(raw).strip().lower()
            if v not in BOOL:
                raise S.Bad(f"{prog} {proc} {path}: not a bool ({raw!r})")
            return BOOL[v]
        try:
            return int(str(raw).strip(), 0)
        except ValueError:
            pass
        v = const_int(T, raw)
        if v is None:
            raise S.Bad(f"{prog} {proc} {path}: neither an integer nor a constant name it knows "
                        f"({raw!r})")
        return v
    if k == "string":
        return str(raw)
    if k == "union":
        if isinstance(raw, dict) and spec.get("discriminant", {}).get("name") in raw:
            return raw
        values = list(raw) if isinstance(raw, (list, tuple)) else [raw]
        if not values or len(values) > 2:
            raise S.Bad(
                f"{prog} {proc} {path}: union needs a discriminant and at most one arm value")
        disc_spec = dict(spec.get("discriminant") or {})
        disc_type = disc_spec.get("type")
        if disc_spec.get("kind") == "basic":
            if disc_type == "bool":
                disc_spec["kind"] = "builtin"
            elif disc_type in T.enums:
                disc_spec = {"kind": "enum",
                             "domain": T.enums[disc_type].get("values") or {}}
            else:
                disc_spec["kind"] = "builtin"
        disc_name = str((spec.get("discriminant") or {}).get("name") or
                        "discriminant")
        disc = coerce_spec(T, prog, proc, path + "." + disc_name,
                           disc_spec, values[0])
        disc_int = disc
        if isinstance(disc, str):
            disc_int = const_int(T, disc)
            if disc_int is None:
                disc_int = (disc_spec.get("domain") or {}).get(disc)
        chosen = next((case for case in spec.get("cases") or []
                       if disc in (case.get("values") or []) or
                       disc_int in (case.get("values_int") or [])), None)
        arm = (chosen or {}).get("arm") if chosen else spec.get("default")
        if not arm:
            if isinstance(disc, int) and not isinstance(disc, bool):
                if len(values) == 2:
                    raise S.Bad(
                        f"{prog} {proc} {path}: undefined union discriminant cannot carry an arm value")
                return {disc_name: disc}
            raise S.Bad(
                f"{prog} {proc} {path}: union discriminant {values[0]!r} has no arm")
        has_value = len(values) == 2
        if arm.get("kind") == "void":
            if has_value:
                raise S.Bad(
                    f"{prog} {proc} {path}: void union arm has an extra value")
            return {disc_name: disc}
        if not has_value:
            raise S.Bad(
                f"{prog} {proc} {path}: union arm {arm.get('name')!r} needs a value")
        arm_spec = dict(arm)
        if arm_spec.get("kind") == "basic":
            arm_type = arm_spec.get("type")
            if arm_type == "bool":
                arm_spec["kind"] = "builtin"
            elif arm_type in T.enums:
                arm_spec = {"kind": "enum",
                            "domain": T.enums[arm_type].get("values") or {}}
            elif isinstance(values[1], (dict, list)):
                return {disc_name: disc, arm.get("name"): values[1]}
            else:
                arm_spec["kind"] = "builtin"
        arm_value = coerce_spec(
            T, prog, proc, path + "." + str(arm.get("name") or "arm"),
            arm_spec, values[1])
        return {disc_name: disc, arm.get("name"): arm_value}
    if k in ("varopaque", "fixopaque"):
        v = str(raw)
        try:
            bytes.fromhex(v)
        except ValueError:
            raise S.Bad(f"{prog} {proc} {path}: {S.hex_why(raw)}")
        return v
    if k in ("vararray", "fixarray"):
        if isinstance(raw, (list, tuple)):
            return list(raw)
        v = str(raw).strip()
        if v.startswith("["):
            try:
                arr = json.loads(v)
            except ValueError:
                _inner = v.strip()[1:-1].strip() if v.strip().endswith("]") else None
                if _inner is None:
                    raise S.Bad(f"{prog} {proc} {path}: an array field but not JSON "
                                f"({raw!r})")
                arr = [x.strip().strip('"').strip("'")
                       for x in _inner.split(",") if x.strip()]
            if not isinstance(arr, list):
                raise S.Bad(f"{prog} {proc} {path}: not an array ({raw!r})")
            return arr
        v = v.lower()
        if v in ("", "none", "empty", "unset"):
            return []
        raise S.Bad(f"{prog} {proc} {path}: it is an array field - write it as a JSON array "
                    f"(an empty array is [], a bitmap is like [3]). Got {raw!r}")
    raise S.Bad(f"{prog} {proc} {path}: a kind that cannot be converted {k!r}")


def arg_map(T, prog, proc, pairs, ops=None):
    flat = {}
    for it in pairs or []:
        flat[it.get("path")] = it.get("value")
    if not ops:
        return {q: coerce(T, prog, proc, q, v) for q, v in flat.items()}
    specs = S.op_specs(T, ops, flat)
    out = {}
    for q, v in flat.items():
        if q not in specs:
            raise S.Bad(f"{prog} COMPOUND: the field {q!r} is not in the op table "
                        f"(the ones there are {sorted(specs)[:8]})")
        out[q] = coerce_spec(T, prog, "COMPOUND", q, specs[q], v)
    return out


def zero(spec):
    k = spec.get("kind")
    if k == "builtin":
        return False if spec.get("type") == "bool" else 0
    if k == "enum":
        return sorted(spec["domain"], key=lambda x: spec["domain"][x])[0]
    if k in ("vararray", "fixarray"):
        return []
    if k == "fixopaque":
        return "00" * int(spec.get("size") or 0)
    if k == "union":
        return {spec["discriminant"]["name"]: 0}
    return ""


HEAD_PATHS = ("tag", "minorversion")


OP_DEFAULT_BYTES = {
    ("OP_EXCHANGE_ID", "eia_clientowner.co_ownerid"): lambda cid: f"h-{cid}".encode().hex(),
}


_FATTR4_NAMED = {
    "size": (4, 64),
    "mode": (33, 32),
}


def _fattr_integer(raw, path, bits):
    if isinstance(raw, bool):
        raise S.Bad(f"{path}: a {bits}-bit integer is needed ({raw!r})")
    try:
        if isinstance(raw, int):
            value = raw
        else:
            text = str(raw).strip()
            if path.endswith(".mode") and re.fullmatch(r"[1-9][0-9]*", text):
                raise S.Bad(
                    f"{path}: an unprefixed digit string is ambiguous for a mode; "
                    "write it as an integer, or as 0o644 or 0644")
            try:
                value = int(text, 0)
            except ValueError:
                value = int(text, 8) if re.fullmatch(r"0[0-7]+", text) else None
    except (TypeError, ValueError):
        value = None
    if value is None or not 0 <= value < (1 << bits):
        raise S.Bad(f"{path}: a {bits}-bit unsigned integer is needed ({raw!r})")
    return value


def _fold_named_fattrs(flat, specs, where, fixes):
    bases = sorted({key[:-len(".attrmask")] for key in specs
                    if key.endswith(".attrmask") and
                    key[:-len(".attrmask")] + ".attr_vals" in specs})
    for base in bases:
        named = {key[len(base) + 1:]: key for key in list(flat)
                 if key.startswith(base + ".") and
                 key not in (base + ".attrmask", base + ".attr_vals")}
        if not named:
            continue
        unsupported = sorted(name for name in named if name not in _FATTR4_NAMED)
        if unsupported:
            raise S.Bad(
                f"{where}: unsupported named fattr4 fields {unsupported!r} under {base}; "
                f"supported named fields are {sorted(_FATTR4_NAMED)!r} "
                "(or write attrmask and attr_vals directly)")
        if base + ".attrmask" in flat or base + ".attr_vals" in flat:
            raise S.Bad(f"{where}: {base} mixes named fattr4 fields with raw attrmask/attr_vals")
        encoded = []
        bits = []
        for name in sorted(named, key=lambda item: _FATTR4_NAMED[item][0]):
            number, width = _FATTR4_NAMED[name]
            value = _fattr_integer(flat[named[name]], named[name], width)
            bits.append(number)
            encoded.append(value.to_bytes(width // 8, "big"))
        words = [0] * (max(bits) // 32 + 1)
        for number in bits:
            words[number // 32] |= 1 << (number % 32)
        for key in named.values():
            flat.pop(key)
        flat[base + ".attrmask"] = words
        flat[base + ".attr_vals"] = b"".join(encoded).hex()
        fixes.append(
            f"{where}: encoded named fattr4 fields {sorted(named)!r} under {base} "
            "as attrmask and attr_vals")


def _nested_tokens(path, base):
    suffix = path[len(base):]
    tokens = []
    while suffix:
        if suffix.startswith("["):
            match = re.match(r"^\[([0-9]+)\]", suffix)
            if not match:
                return None
            tokens.append(int(match.group(1)))
            suffix = suffix[match.end():]
        elif suffix.startswith("."):
            match = re.match(r"^\.([A-Za-z_][A-Za-z0-9_]*)", suffix)
            if not match:
                return None
            tokens.append(match.group(1))
            suffix = suffix[match.end():]
        else:
            return None
    return tokens


def _put_nested(current, tokens, value, path):
    if tokens == ["declared_length"]:
        if isinstance(current, dict) and "declared_length" in current:
            current = copy.deepcopy(current)
            current["declared_length"] = value
            return current
        return {"data": copy.deepcopy(current) if current is not None else [],
                "declared_length": value}
    if not tokens:
        return value
    root = copy.deepcopy(current)
    if root is None:
        root = [] if isinstance(tokens[0], int) else {}
    node = root
    for pos, token in enumerate(tokens):
        last = pos == len(tokens) - 1
        next_token = None if last else tokens[pos + 1]
        if isinstance(token, int):
            if not isinstance(node, list):
                raise S.Bad(f"{path}: cannot put an indexed child inside {type(node).__name__}")
            while len(node) <= token:
                node.append(None)
            if last:
                if node[token] not in (None, value):
                    raise S.Bad(f"{path}: conflicts with the aggregate value already written")
                node[token] = value
            else:
                if node[token] is None:
                    node[token] = [] if isinstance(next_token, int) else {}
                node = node[token]
        else:
            if not isinstance(node, dict):
                raise S.Bad(f"{path}: cannot put field {token!r} inside {type(node).__name__}")
            if last:
                if token in node and node[token] != value:
                    raise S.Bad(f"{path}: conflicts with the aggregate value already written")
                node[token] = value
            else:
                if token not in node or node[token] is None:
                    node[token] = [] if isinstance(next_token, int) else {}
                node = node[token]
    return root


def _fold_nested_fields(flat, specs, where, fixes):
    folded = []
    for path in sorted(list(flat), key=lambda item: (len(item), item)):
        if path in specs:
            continue
        bases = [base for base in specs
                 if path.startswith(base + ".") or path.startswith(base + "[")]
        if not bases:
            continue
        base = max(bases, key=len)
        tokens = _nested_tokens(path, base)
        if not tokens:
            continue
        flat[base] = _put_nested(flat.get(base), tokens, flat[path], path)
        flat.pop(path)
        folded.append((path, base))
    if folded:
        fixes.append(
            f"{where}: folded nested fields "
            + ", ".join(f"{path} into {base}" for path, base in folded))


def fix_args(T, R, prog, proc, pairs, ops, slots, mut, where, fixes, cid="x",
             ident=None, dropped_out=None):
    flat = {}
    for it in pairs or []:
        flat[it.get("path")] = it.get("value")

    def specs_of(f):
        return S.op_specs(T, ops, f) if ops else T.arg_paths(prog, proc, f)

    def role_at(key):
        if not ops:
            return S.role_of(R, prog, proc, key, T)
        j = int(key.split("]", 1)[0][len("ops["):])
        return S.role_of_op(R, (ops[j] or {}).get("op"),
                            key.split("].", 1)[1] if "]." in key else "")

    head = {}
    if ops:
        for key in HEAD_PATHS:
            if key not in flat:
                continue
            v = flat.pop(key)
            if key == "minorversion":
                want = S.nfs4_minor(prog)
                try:
                    got = int(str(v).strip(), 0)
                except (TypeError, ValueError):
                    got = None
                if got != want:
                    fixes.append(f"{where}: minorversion {v!r} disagrees with prog {prog} "
                                 f"- wrote it as {want} to follow prog")
                head[key] = want
            else:
                head[key] = v
        if head:
            fixes.append(f"{where}: took the COMPOUND head fields {sorted(head)} as head fields "
                         f"rather than op fields")

    drop_h = []
    for key in sorted(flat):
        try:
            r = role_at(key)
        except (S.Bad, ValueError, IndexError, xdr.XdrError):
            continue
        if r in S.HARNESS_FILLS:
            flat.pop(key)
            drop_h.append(f"{key}({r})")
    if drop_h:
        fixes.append(f"{where}: took the fields the runner fills, {drop_h}, out of the seed "
                     f"- not refusing it, sending the runner's values")

    explicit_specs = specs_of(flat)
    _fold_named_fattrs(flat, explicit_specs, where, fixes)
    explicit_specs = specs_of(flat)
    _fold_nested_fields(flat, explicit_specs, where, fixes)

    for _ in range(4):
        add = {}
        for key, lf in specs_of(flat).items():
            if key in flat:
                continue
            try:
                r = role_at(key)
            except (S.Bad, ValueError, IndexError, xdr.XdrError):
                continue
            if r not in S.SEED_FILLS:
                continue
            if r == "identity_slot":
                if not slots:
                    nm = str(ident or "owner")
                    slots.append(nm)
                    fixes.append(f"{where}: {key} is an identity slot but slots was empty, "
                                 f"so the slot was made from that step's identity {nm!r}")
                add[key] = "$" + sorted(slots)[0]
            else:
                mk = None
                if ops:
                    j = int(key.split("]", 1)[0][len("ops["):])
                    mk = OP_DEFAULT_BYTES.get(((ops[j] or {}).get("op"),
                                               key.split("].", 1)[1]
                                               if "]." in key else ""))
                add[key] = mk(cid) if mk else zero(lf)
        if not add:
            break
        flat.update(add)
        fixes.append(f"{where}: filled the missing fields {sorted(add)} with their type defaults")

    final = specs_of(flat)
    _fold_named_fattrs(flat, final, where, fixes)
    final = specs_of(flat)
    _fold_nested_fields(flat, final, where, fixes)
    final = specs_of(flat)
    drop = sorted(k for k in flat if k not in final)
    if drop:
        accepted = sorted(set(final) | (set(HEAD_PATHS) if ops else set()))
        reason = "it is neither a selected union arm nor a field in the operation table"
        if dropped_out is not None:
            dropped_out.extend({"step": where, "field": key, "reason": reason,
                                "accepted": accepted} for key in drop)
        for k in drop:
            flat.pop(k)
        fixes.append(f"{where}: dropped the fields {drop}: {reason}; "
                     f"accepted fields for that op are {accepted}")
    out = {q: coerce_spec(T, prog, "COMPOUND" if ops else proc, q, final[q], v)
           for q, v in flat.items()}
    for key in list(out):
        if key.endswith(("csa_sec_parms", "bca_sec_parms")):
            out[key] = normalize_callback_security(out[key])
    out.update(head)
    clamp_session(out, ops, where, fixes)
    return out


CHAN_MIN = {"csa_fore_chan_attrs.ca_maxrequests": 8,
            "csa_back_chan_attrs.ca_maxrequests": 1,
            "csa_fore_chan_attrs.ca_maxrequestsize": 4096,
            "csa_fore_chan_attrs.ca_maxresponsesize": 4096,
            "csa_fore_chan_attrs.ca_maxoperations": 8,
            "csa_back_chan_attrs.ca_maxrequestsize": 4096,
            "csa_back_chan_attrs.ca_maxresponsesize": 4096,
            "csa_back_chan_attrs.ca_maxoperations": 2}


def _callback_flavor(value):
    aliases = {
        False: "AUTH_NONE", 0: "AUTH_NONE", "0": "AUTH_NONE",
        "AUTH_NONE": "AUTH_NONE", "AUTH_NULL": "AUTH_NONE",
        "RPC_AUTH_NULL": "AUTH_NONE",
        True: "AUTH_SYS", 1: "AUTH_SYS", "1": "AUTH_SYS",
        "AUTH_SYS": "AUTH_SYS", "AUTH_UNIX": "AUTH_SYS",
        "RPC_AUTH_UNIX": "AUTH_SYS",
        6: "RPCSEC_GSS", "6": "RPCSEC_GSS",
        "RPCSEC_GSS": "RPCSEC_GSS", "RPC_AUTH_GSS": "RPCSEC_GSS",
    }
    return aliases.get(value, aliases.get(str(value).strip().upper()))


def _callback_sec_parm(value, uid=0, gid=0):
    if isinstance(value, dict):
        row = dict(value)
        flavor = _callback_flavor(row.get("cb_secflavor"))
    else:
        row, flavor = {}, _callback_flavor(value)
    if flavor is None:
        raise S.Bad(f"callback security flavor {value!r} is not AUTH_NONE, AUTH_SYS, or RPCSEC_GSS")
    row["cb_secflavor"] = {"AUTH_NONE": 0, "AUTH_SYS": 1, "RPCSEC_GSS": 6}[flavor]
    if flavor == "AUTH_SYS":
        defaults = {"stamp": 0, "machinename": "",
                    "uid": uid, "gid": gid, "gids": []}
        supplied = row.get("cbsp_sys_cred")
        if supplied is not None and not isinstance(supplied, dict):
            raise S.Bad("callback AUTH_SYS cbsp_sys_cred has to be a record")
        defaults.update(supplied or {})
        row["cbsp_sys_cred"] = defaults
    elif flavor == "RPCSEC_GSS":
        defaults = {
            "gcbp_service": "RPC_GSS_SVC_NONE",
            "gcbp_handle_from_server": "",
            "gcbp_handle_from_client": "",
        }
        supplied = row.get("cbsp_gss_handles")
        if supplied is not None and not isinstance(supplied, dict):
            raise S.Bad("callback RPCSEC_GSS cbsp_gss_handles has to be a record")
        defaults.update(supplied or {})
        row["cbsp_gss_handles"] = defaults
    return row


def normalize_callback_security(value):
    rows = value if isinstance(value, list) else [value]
    if not rows or rows == [None] or rows == [""]:
        rows = ["AUTH_NONE"]
    if len(rows) >= 3 and _callback_flavor(
            rows[0].get("cb_secflavor") if isinstance(rows[0], dict) else rows[0]) == "AUTH_SYS" \
            and isinstance(rows[1], int) and isinstance(rows[2], int):
        return [_callback_sec_parm(rows[0], rows[1], rows[2])]
    return [_callback_sec_parm(row) for row in rows]


def clamp_session(out, ops, where, fixes):
    for j, o in enumerate(ops or []):
        if (o or {}).get("op") != "OP_CREATE_SESSION":
            continue
        key = f"ops[{j}].csa_sec_parms"
        before = out.get(key)
        after = normalize_callback_security(before)
        if before != after:
            out[key] = after
            fixes.append(f"{where}: normalised CREATE_SESSION callback security into callback_sec_parms4 records")
        for sub, lo in CHAN_MIN.items():
            key = f"ops[{j}].{sub}"
            v = out.get(key)
            if isinstance(v, int) and not isinstance(v, bool) and v < lo:
                out[key] = lo
                fixes.append(f"{where}: raised {sub} from {v} to {lo} - below that "
                             f"the server refuses CREATE_SESSION with NFS4ERR_TOOSMALL "
                             f"and no session is made (measured)")


def fill_teardown(T, R, prog, proc, args, steps_args, derived, where):
    paths = T.arg_paths(prog, proc)
    for p, spec in paths.items():
        try:
            r = S.role_of(R, prog, proc, p, T)
        except S.Bad:
            continue
        if r not in ("fixed", "value") or p in args:
            continue
        src = next((a[p] for a in steps_args if p in a), None)
        args[p] = src if src is not None else zero(spec)
        derived.append({"at": where, "path": p, "value": args[p],
                        "from": "the steps value of the same procedure" if src is not None
                                else "the type default"})
    return args


def seed_filled(T, R, prog, proc):
    out = {}
    for p, spec in T.arg_paths(prog, proc).items():
        try:
            role = S.role_of(R, prog, proc, p, T)
        except S.Bad:
            continue
        if role in S.HARNESS_FILLS:
            continue
        out[p] = (spec, role)
    return out


CONCUR_PRECOND = S.CONCUR_PRECOND


STATEID_PRODUCER = {"OP_OPEN": ("open_stateid", "deleg_stateid"),
                    "OP_LOCK": ("lock_stateid",)}
STATEID_CONSUMER = {"OP_DELEGRETURN": "deleg_stateid",
                    "OP_CLOSE": "open_stateid",
                    "OP_OPEN_DOWNGRADE": "open_stateid",
                    "OP_LOCKU": "lock_stateid",
                    "OP_READ": "open_stateid",
                    "OP_WRITE": "open_stateid",
                    "OP_SETATTR": "open_stateid"}


_FIX = []


def check_overlap_binds(g):
    by = {}
    for i, st in enumerate(g.get("steps") or []):
        lab = str(st.get("overlap") or "")
        if lab:
            by.setdefault(lab, []).append((i, st))
    for lab, units in by.items():
        if len(units) < 2:
            continue
        pre = {}
        _first = min(i for i, _s in units)
        for j, st0 in enumerate(g.get("steps") or []):
            if j >= _first:
                break
            for op0 in [str(o.get("op") or "") for o in (st0.get("ops") or [])]:
                for k0 in STATEID_PRODUCER.get(op0, ()):
                    pre.setdefault(k0, j)
        made = {}
        for i, st in units:
            ops = [str(o.get("op") or "") for o in (st.get("ops") or [])]
            for op in ops:
                need = STATEID_CONSUMER.get(op)
                if need and need in made and need not in pre:
                    raise S.Bad(
                        f"steps[{i}]: {op} uses {need}, and it is in the **same overlap "
                        f"({lab!r})** as steps[{made[need]}], which gives that value. "
                        f"Overlapping steps are **encoded together and sent at the same "
                        f"time**, so at that moment there is no response from the earlier step - "
                        f"the measurement ends as setup_failed. Write it one of two ways: "
                        f"(1) put the step that gives the value **outside** the overlap and send what it "
                        f"overlaps with through `contend`, (2) have the overlapping side race with another op "
                        f"that does not use that stateid")
            for op in ops:
                for k in STATEID_PRODUCER.get(op, ()):
                    made.setdefault(k, i)


SERVER_STATE_NEEDS = {
    "OP_CREATE_SESSION": {"clientid"},
    "OP_SETCLIENTID_CONFIRM": {"clientid"},
    "OP_RENEW": {"clientid"},
    "OP_DESTROY_CLIENTID": {"clientid"},
    "OP_SEQUENCE": {"sessionid"},
    "OP_DESTROY_SESSION": {"sessionid"},
    "OP_CLOSE": {"open_stateid"},
    "OP_OPEN_DOWNGRADE": {"open_stateid"},
    "OP_READ": {"open_stateid"},
    "OP_WRITE": {"open_stateid"},
    "OP_SETATTR": {"open_stateid"},
    "OP_COPY_NOTIFY": {"open_stateid"},
    "OP_COPY": {"open_stateid"},
    "OP_CLONE": {"open_stateid"},
    "OP_LOCKU": {"lock_stateid"},
    "OP_DELEGRETURN": {"deleg_stateid"},
}

ANONYMOUS_STATEID_OPS = {"OP_READ", "OP_WRITE", "OP_SETATTR",
                         "OP_COPY", "OP_CLONE"}


def check_server_state_order(R, harness):
    have = set()
    derived = []
    producers = {
        "OP_EXCHANGE_ID": {"clientid"},
        "OP_SETCLIENTID": {"clientid"},
        "OP_CREATE_SESSION": {"sessionid"},
        "OP_OPEN": {"open_stateid", "deleg_stateid"},
        "OP_LOCK": {"lock_stateid"},
    }
    for index, step in enumerate(harness.get("steps") or []):
        made = set()
        minor = (S.nfs4_minor(step.get("prog"))
                 if str(step.get("prog") or "").startswith("nfs4") else 0)
        for row in step.get("ops") or []:
            op = str((row or {}).get("op") or "")
            missing = sorted(SERVER_STATE_NEEDS.get(op, set()) - have)
            if missing:
                if (minor >= 1 and set(missing) <= made and
                        set(missing) <= {"open_stateid", "lock_stateid",
                                         "deleg_stateid"}):
                    row["stateid_source"] = "current"
                    derived.append({
                        "at": f"steps[{index}]", "op": op,
                        "value": "current stateid (seqid=1, other=0)",
                        "from": "an earlier operation in the same NFSv4.1+ COMPOUND"})
                elif (op in ANONYMOUS_STATEID_OPS and
                      set(missing) == {"open_stateid"}):
                    row["stateid_source"] = "anonymous"
                    derived.append({
                        "at": f"steps[{index}]", "op": op,
                        "value": "anonymous stateid (all zero)",
                        "from": "builder-filled special stateid accepted by nfs4_preprocess_stateid_op"})
                else:
                    raise S.Bad(
                        f"steps[{index}]: {op} needs prior server state {missing}, "
                        "but no earlier successful producer step supplies it")
            if str((row or {}).get("expect") or "NFS4_OK") == "NFS4_OK":
                made.update(producers.get(op, ()))
        have.update(made)
    return derived


def wrap_race_block(g, why, fixes):
    st = g.get("steps") or []
    if len(st) < 2:
        return False
    reps = [int(s.get("repeat") or 1) for s in st]
    tm = max(reps + [1])
    if tm < 2:
        tm = 32
    tm = min(tm, 256)
    g["repeat_blocks"] = [{"from": 0, "to": len(st) - 1, "times": tm,
                           "why": f"the machine filled it: {why} - but "
                                  f"nothing was written to overlap with. Taking the second declared way, "
                                  f"setup through the race runs as one block {tm} times"}]
    for s in st:
        if int(s.get("repeat") or 1) > 1 and not (s.get("action") or "").strip():
            s["repeat"] = 1
    if fixes is not None:
        fixes.append(f"nothing to overlap with, so steps[0..{len(st) - 1}] were wrapped in "
                     f"repeat_blocks times={tm} - the setup runs again "
                     f"on every round. The block took over the steps' repeat")
    return True


def check_contention(rec, g):
    h = rec.get("hypothesis") or {}
    pre = " ".join(f"{x.get('what') or ''} {x.get('why') or ''}"
                   for x in h.get("preconditions") or [])
    why = ("the class is concurrency" if h.get("class") == "concurrency"
           else "the premise requires a race" if CONCUR_PRECOND.search(pre) else None)
    if why is None:
        return
    if (g.get("contend") or g.get("repeat_blocks")
            or any(s.get("overlap") for s in g.get("steps") or [])):
        return
    if wrap_race_block(g, why, _FIX):
        return
    raise S.Bad(
        f"{why} - but **there is nothing at all to overlap**: contend is empty, "
        f"repeat_blocks is empty, and no step has an overlap. Then the steps run "
        f"one after another and no race is exercised. Write one of these: "
        f"(1) `contend` - the step to send as what it overlaps with, its `at` (which steps entry "
        f"it overlaps) and a conn **different** from that step's, (2) `repeat_blocks` - from the step that "
        f"builds the state through the race as one block, 2-256 times, (3) the "
        f"same `overlap` name on the two steps to overlap. These describe the actual remote request "
        f"sequence; do not add sleeps or fault injection to manufacture an overlap.")


def _ctl_norm(c):
    c = dict(c or {})
    for key, name in (("args", "path"), ("slots", "name")):
        v = c.get(key)
        if isinstance(v, list):
            c[key] = {str((x or {}).get(name)): (x or {}).get("value")
                      for x in v if isinstance(x, dict) and x.get(name)}
    return c


def leak_oracle_of(g):
    o = g.get("oracle") or {}
    return [{"kind": "leak", "spec": o.get("spec"), "why": o.get("why"),
             "control": _ctl_norm(o.get("control"))}]


def pick_oracle(rec, g):
    _k = ((g.get("oracle") or {}).get("kind") or "").strip().lower()
    if _k == "leak":
        return leak_oracle_of(g)
    want = ((g.get("oracle") or {}).get("sanitizer") or "").strip().upper()
    have = rec.get("oracle") or []
    if want not in ("KASAN", "KCSAN", "UBSAN", "KMSAN"):
        return have
    keep = [o for o in have
            if (o.get("match") or "").lstrip().upper().startswith(want)]
    if keep:
        return keep
    fn = (((rec.get("fact") or {}).get("unit") or {}).get("fn") or "").strip()
    what = {"KCSAN": "data-race", "KMSAN": "uninit-value"}.get(
        want, "any report")
    why = ((g.get("oracle") or {}).get("why") or "").strip()
    m = f"{want}: {what} in {fn or 'the target function'}"
    if why:
        m += f" — {why[:160]}"
    return [{"kind": "sanitizer", "match": m,
             "control": _ctl_norm(((g or {}).get("oracle") or {}).get("control"))}]



_ORACLE_HEAD = re.compile(
    r"(?:BUG:\s*)?(KASAN|KCSAN|KMSAN|UBSAN):[^\n;]*?\bin\s+([A-Za-z_][A-Za-z0-9_]*)")
_SYMBOL_CACHE = {}


def _kernel_symbols(kind):
    kind = str(kind or "").lower()
    if kind not in _SYMBOL_CACHE:
        build = PREP / "work/build" / kind
        path = build / "System.map"
        names = set()
        if path.is_file():
            for line in path.read_text(errors="replace").splitlines():
                fields = line.split()
                if len(fields) >= 3:
                    names.add(fields[2])
        modules = [build / rel for rel in (
            "fs/nfsd/nfsd.ko", "fs/lockd/lockd.ko", "net/sunrpc/sunrpc.ko")]
        for module in modules:
            if not module.is_file():
                continue
            proc = subprocess.run(
                ["nm", "--defined-only", str(module)], text=True,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
            for line in proc.stdout.splitlines():
                fields = line.split()
                if len(fields) >= 3:
                    names.add(fields[-1])
        _SYMBOL_CACHE[kind] = names
    return _SYMBOL_CACHE[kind]


def validate_oracle_target_symbols(oracles, symbols=None, source_functions=None):
    if symbols is None:
        symbols = {kind: _kernel_symbols(kind) for kind in ("kasan", "kcsan", "kmsan")}
    kernel_functions = set().union(*(set(names or ()) for names in symbols.values()))
    if source_functions is None:
        source_functions = set(load_surface()[0])
    known = kernel_functions | set(source_functions or ())
    for oracle in oracles or []:
        match = str(oracle.get("match") or "")
        for kind, function in _ORACLE_HEAD.findall(match):
            if not known:
                raise S.Bad(f"the {kind} lab kernel symbol list is unavailable")
            if function not in known:
                raise S.Bad(
                    f"oracle report target {function!r} is not a complete symbol in the "
                    f"{kind} lab kernel; write the full C function name")

FORE_CHAN = {"ca_headerpadsize": 0, "ca_maxrequestsize": 65536,
             "ca_maxresponsesize": 65536, "ca_maxresponsesize_cached": 0,
             "ca_maxoperations": 8, "ca_maxrequests": 8, "ca_rdma_ird": []}
BACK_CHAN = {"ca_headerpadsize": 0, "ca_maxrequestsize": 65536,
             "ca_maxresponsesize": 65536, "ca_maxresponsesize_cached": 0,
             "ca_maxoperations": 2, "ca_maxrequests": 1, "ca_rdma_ird": []}
SEQ_ARGS = {"sa_cachethis": False}
NEEDS_CLIENTID_40 = ("OP_OPEN", "OP_OPEN_CONFIRM", "OP_OPEN_DOWNGRADE",
                     "OP_CLOSE", "OP_LOCK", "OP_LOCKU", "OP_LOCKT",
                     "OP_DELEGRETURN", "OP_RENEW", "OP_RELEASE_LOCKOWNER")


def ok_status(T, prog, proc):
    try:
        dom = T.result_status(prog, proc)
    except (xdr.XdrError, KeyError):
        return None
    if not dom:
        return None
    return min(dom, key=lambda n: dom[n])



def normalize_nullable_step(step, where):
    ops = step.get("ops") or []
    for index, row in enumerate(ops):
        if not isinstance(row, dict):
            raise S.Bad(f"{where}.ops[{index}] is not an object")
        for key in tuple(row):
            if row[key] is None:
                row.pop(key)
        named, raw = "op" in row, "opnum" in row
        if named == raw:
            raise S.Bad(
                f"{where}.ops[{index}] must select exactly one of op or opnum")
        if named and "body_hex" in row:
            raise S.Bad(f"{where}.ops[{index}] named operation has raw body_hex")
        if raw and "expect" in row:
            raise S.Bad(f"{where}.ops[{index}] raw operation has named expect")
        if raw and "body_hex" not in row:
            raise S.Bad(
                f"{where}.ops[{index}] raw operation needs body_hex (use an empty string for no body)")
    if "wire" not in step:
        return
    wire = step.get("wire")
    if not isinstance(wire, dict):
        raise S.Bad(f"{where}.wire is not an object")
    wire = {key: value for key, value in wire.items() if value is not None}
    if wire:
        step["wire"] = wire
    else:
        step.pop("wire", None)


def normalize_wire_step(step, where):
    wire = step.get("wire")
    if not wire:
        return
    for key in ("credential_length", "verifier_length"):
        if key in wire:
            wire[key] = wire_u32(wire[key], f"{where}.wire.{key}")
    if "record_length" in wire:
        wire["record_length"] = wire_u32(
            wire["record_length"], f"{where}.wire.record_length")
        if wire["record_length"] > 0x7fffffff:
            raise S.Bad(
                f"{where}.wire.record_length does not fit in the 31-bit record marker")


def normalize_raw_ops(step, where):
    for index, row in enumerate(step.get("ops") or []):
        if "opnum" not in row:
            continue
        row["opnum"] = wire_u32(row["opnum"], f"{where}.ops[{index}].opnum")
        body = str(row.get("body_hex") or "")
        try:
            bytes.fromhex(body)
        except ValueError:
            raise S.Bad(f"{where}.ops[{index}].body_hex is not even-length hex")
        row["body_hex"] = body


def output_op(row, include_expect=True):
    if "opnum" in row:
        return {"opnum": row["opnum"], "body_hex": row.get("body_hex") or ""}
    return {"op": row.get("op"),
            **({"expect": row["expect"]}
               if include_expect and row.get("expect") else {})}

def wrap_op(prog, proc, entry):
    if not (str(prog).startswith("nfs4.") and str(proc).upper().startswith("OP_")):
        return False
    if entry.get("ops"):
        return False
    entry["ops"] = [{"op": str(proc).upper(),
                     **({"expect": entry["expect_reply"]} if entry.get("expect_reply")
                        else {})}]
    for it in entry.get("args") or []:
        if not str(it.get("path") or "").startswith("ops["):
            it["path"] = "ops[0]." + str(it.get("path") or "")
    return True


def card_program_matches(program, version, generated):
    raw = re.sub(r"\s*\([^)]*\)\s*$", "", str(program or "").upper())
    want = re.sub(r"[^A-Z0-9.]", "", raw)
    ver = re.sub(r"[^0-9.]", "", str(version or "").upper())
    got = re.sub(r"[^A-Z0-9.]", "", str(generated or "").upper())
    if want in ("NFSCB", "NFS4CB") and got == "NFS4CB":
        return True
    if want in ("NFSACL", "NFSACL3") and got in ("NFSACL", "NFSACL3"):
        return True
    if want == got:
        return True
    if want.endswith("V" + ver) and ver:
        want = want[:-(len(ver) + 1)]
    return bool(ver and got in {want + ver, want + "V" + ver}) or \
        bool(want == "NFS" and ver == "4" and got.startswith("NFS4"))


def callback_reply_action_matches(sketch, action, generated_program):
    if action != "await_callback" or not card_program_matches(
            sketch.get("program"), sketch.get("version"), generated_program):
        return False
    request = str(sketch.get("request") or "").upper()
    fields = sketch.get("fields") or []
    return ("REPLY" in request or any(
        str(row.get("field") or "").lower() in ("calldir", "rpc.direction", "rpc.message_type")
        and "REPLY" in str(row.get("value") or "").upper()
        for row in fields))


def _server_callback_step(step):
    prog = re.sub(r"[^a-z0-9]", "", str(step.get("program") or "").lower())
    proc = normalize_proc_label(step.get("procedure")).upper()
    return prog in ("nfscb", "nfs4cb") or proc.startswith("CB_")


def callback_language_gap(sketch):
    if any(_server_callback_step(row) for row in sketch) and not \
            (LAB.get("capabilities") or {}).get("callback_listener"):
        return "harness language cannot express server-to-client callbacks: callback_listener is false"
    return ""


def _transport_step(step):
    return str(step.get("program") or "").strip().lower() in ("tcp", "transport")


def transport_action_matches(step, action):
    if not _transport_step(step):
        return False
    text = " ".join(str(step.get(k) or "") for k in ("request", "procedure")).lower()
    words = {"open": ("open", "connect"), "close": ("close", "fin"),
             "reset": ("reset", "rst"), "reconnect": ("reconnect",)}
    return any(word in text for word in words.get(action, ()))


def request_step_indexes(sketch, generated_steps):
    indexes = [i for i, row in enumerate(generated_steps)
               if str(row.get("action") or "") != "listen"]
    if len(indexes) != len(sketch):
        if any(_transport_step(row) for row in sketch):
            raise S.Bad("harness language cannot express every declared transport step as a connection action")
        raise S.Bad(f"steps has {len(generated_steps)} entries ({len(indexes)} requests after listen preparation) "
                    f"but the immutable S1 request_sketch has {len(sketch)}")
    return indexes


FH_OPS = ("OP_PUTFH", "OP_PUTROOTFH", "OP_PUTPUBFH", "OP_RESTOREFH")


def insert_op(gs, at, op, extra, g, blk, i):
    ops = list(gs.get("ops") or [])
    gs["ops"] = ops[:at] + [{"op": op, "expect": "NFS4_OK"}] + ops[at:]
    _ins = g.setdefault("_ops_inserted", {})
    _ins[f"{blk}:{i}"] = int(_ins.get(f"{blk}:{i}") or 0) + 1

    def shift(pth):
        q = str(pth or "")
        if not q.startswith("ops["):
            return pth
        try:
            j = int(q.split("]", 1)[0][len("ops["):])
        except ValueError:
            return pth
        return f"ops[{j + 1}]" + q.split("]", 1)[1] if j >= at else pth

    gs["args"] = [{"path": shift(it.get("path")), "value": it.get("value")}
                  for it in (gs.get("args") or [])] + \
                 [{"path": f"ops[{at}].{k}", "value": v}
                  for k, v in (extra or {}).items()]
    for row in gs.get("gate_fields") or []:
        row["field"] = shift(row.get("field"))


def _one_fs(gs):
    for it in gs.get("args") or []:
        if str(it.get("path") or "").endswith("rca_one_fs"):
            v = it.get("value")
            return v is True or str(v).strip().lower() in ("true", "1")
    return False


def add_session_ops(T, items, g, fixes):
    for blk, i, prog, gs in items:
        ops = gs.get("ops") or []
        if not ops:
            continue
        first = (ops[0] or {}).get("op")
        if S.nfs4_minor(prog or "") >= 1 and first and first != "OP_SEQUENCE" \
                and not T.op_first_allowed(first):
            insert_op(gs, 0, "OP_SEQUENCE", SEQ_ARGS, g, blk, i)
            fixes.append(f"{blk}[{i}]: the first op is {first}, so OP_SEQUENCE was put in front "
                         f"(a COMPOUND of 4.1+ only runs inside a session)")
        names = [(o or {}).get("op") for o in (gs.get("ops") or [])]
        need_fh = [n for n in names if n and T.op_needs_fh(n)]
        if "OP_RECLAIM_COMPLETE" in names and _one_fs(gs):
            need_fh.append("OP_RECLAIM_COMPLETE")
        if not any(n in FH_OPS for n in names) and need_fh:
            at = 1 if names[:1] == ["OP_SEQUENCE"] else 0
            insert_op(gs, at, "OP_PUTFH", None, g, blk, i)
            need = need_fh[0]
            fixes.append(f"{blk}[{i}]: {need} needs a current handle but no op in front "
                         f"puts one up, so OP_PUTFH was put at ops[{at}] "
                         f"(the handle is filled by the runner)")


def _cstep(prog, as_, conn, ops):
    return {"prog": prog, "proc": "COMPOUND", "as": as_, "conn": conn,
            "expect_reply": "NFS4_OK",
            "ops": [{"op": o, "expect": "NFS4_OK"} for o in ops]}


def session_steps(prog, as_, conn, cid, slot=None, reclaim=True):
    if S.nfs4_minor(prog) >= 1:
        hs = [_cstep(prog, as_, conn, ["OP_EXCHANGE_ID"]),
              _cstep(prog, as_, conn, ["OP_CREATE_SESSION"])]
        if reclaim:
            hs.append(_cstep(prog, as_, conn,
                             ["OP_SEQUENCE", "OP_RECLAIM_COMPLETE"]))
        ss = [{"args": {"ops[0].eia_clientowner.co_ownerid":
                            f"h-{cid}".encode().hex(),
                        "ops[0].eia_flags": 0,
                        "ops[0].eia_state_protect.spa_how": "SP4_NONE",
                        "ops[0].eia_client_impl_id": []}},
              {"args": dict({"ops[0].csa_flags": 2,
                             "ops[0].csa_cb_program": 0x40000000,
                             "ops[0].csa_sec_parms": [{"cb_secflavor": 0}]},
                            **{f"ops[0].csa_fore_chan_attrs.{k}": v
                               for k, v in FORE_CHAN.items()},
                            **{f"ops[0].csa_back_chan_attrs.{k}": v
                               for k, v in BACK_CHAN.items()})},
              {"args": dict({f"ops[0].{k}": v for k, v in SEQ_ARGS.items()},
                            **{"ops[1].rca_one_fs": False})}]
        return hs, ss[:len(hs)]
    hs = [_cstep(prog, as_, conn, ["OP_SETCLIENTID"]),
          _cstep(prog, as_, conn, ["OP_SETCLIENTID_CONFIRM"])]
    ss = [{"args": {
                    "ops[0].client.id": "$" + str(slot),
                    "ops[0].callback.cb_program": 0,
                    "ops[0].callback.cb_location.na_r_netid": "tcp",
                    "ops[0].callback.cb_location.na_r_addr": "0.0.0.0.0.0",
                    "ops[0].callback_ident": 0}},
          {"args": {}}]
    return hs, ss


GRACE_OPS = ("OP_OPEN", "OP_LOCK", "OP_LOCKT", "OP_LOCKU")


def insert_steps(harness, sd, pos, hs, ss):
    k = len(hs)
    for step in hs:
        step.setdefault("expect_reply", step.get("expect") or "NFS4_OK")
        step.pop("expect", None)
        step.setdefault("passes", [])
        step.setdefault("gate_fields", [])
    steps = harness.get("steps") or []
    _lab = str((steps[pos].get("overlap") if pos < len(steps) else "") or "")
    if _lab:
        _ix = [i for i, s0 in enumerate(steps) if str(s0.get("overlap") or "") == _lab]
        if _ix and min(_ix) < pos <= max(_ix):
            harness["notes"] = (harness.get("notes") or []) + [
                f"moved the {len(hs)} steps to insert in front of the overlap {_lab!r} group (steps[{min(_ix)}]) "
                f"- inserting into the middle of a group breaks it up and it is not sent together"]
            pos = min(_ix)
    harness["steps"] = steps[:pos] + hs + steps[pos:]
    ssteps = sd.get("steps") or []
    sd["steps"] = ssteps[:pos] + ss + ssteps[pos:]

    def sh(x):
        return x + k if isinstance(x, int) and x >= pos else x

    for _o in (harness.get("oracle") or []):
        _control = _o.get("control") or {}
        if isinstance(_control.get("step"), int):
            _control["step"] = sh(_control["step"])
    for rb in harness.get("repeat_blocks") or []:
        rb["from"], rb["to"] = sh(rb["from"]), sh(rb["to"])
    for c in harness.get("contend") or []:
        c["at"] = sh(c.get("at"))


def add_reclaim(T, harness, sd, fixes):
    steps = harness.get("steps") or []
    ops_at = [[o.get("op") for o in (st.get("ops") or [])] for st in steps]
    if any("OP_RECLAIM_COMPLETE" in o for o in ops_at):
        return
    cs = next((i for i, o in enumerate(ops_at) if "OP_CREATE_SESSION" in o), None)
    grace = next((i for i, o in enumerate(ops_at)
                  if set(o) & set(GRACE_OPS)), None)
    if cs is None or grace is None or grace <= cs:
        return
    st = steps[cs]
    hs = [_cstep(st.get("prog"), st.get("as"), st.get("conn"),
                 ["OP_SEQUENCE", "OP_RECLAIM_COMPLETE"])]
    ss = [{"args": dict({f"ops[0].{k}": v for k, v in SEQ_ARGS.items()},
                        **{"ops[1].rca_one_fs": False})}]
    insert_steps(harness, sd, cs + 1, hs, ss)
    fixes.append(f"inserted SEQUENCE+RECLAIM_COMPLETE at steps[{cs + 1}] - "
                 f"without it, sending {ops_at[grace]} has the server refuse it with "
                 f"NFS4ERR_GRACE (the later step numbers were pushed by 1)")
    harness["steps_changed"] = list(harness.get("steps_changed") or []) + \
        ["inserted a RECLAIM_COMPLETE step (grace)"]


def needs_open_stateid(T, op):
    if op in ("OP_OPEN", "OP_SEQUENCE"):
        return False
    try:
        at = T.op_arg_type(op)
        if isinstance(at, (tuple, list)):
            at = at[1] if len(at) > 1 else None
        if not at:
            return False
        return any("stateid" in (lf.get("path") or "")
                   for lf in T.op_leaves(at))
    except (xdr.XdrError, KeyError, TypeError):
        return False


def add_open(T, harness, sd, fixes):
    steps = harness.get("steps") or []
    ops_at = [[(o or {}).get("op") for o in (st.get("ops") or [])]
              for st in steps]
    opened = next((i for i, o in enumerate(ops_at) if "OP_OPEN" in o), None)
    need = next((i for i, o in enumerate(ops_at)
                 if any(x and needs_open_stateid(T, x) for x in o)), None)
    if need is None or (opened is not None and opened <= need):
        return
    st = steps[need]
    if S.nfs4_minor(st.get("prog") or "") < 1:
        return
    sess = next((i for i, o in enumerate(ops_at)
                 if "OP_CREATE_SESSION" in o), None)
    if sess is None or sess >= need:
        return
    slot = (sorted(harness.get("slots") or []) or [None])[0]
    if slot is None:
        slot = "open_owner"
        harness["slots"] = list(harness.get("slots") or []) + [slot]
        sd.setdefault("slots", {})[slot] = slot.encode().hex()
    hs = [_cstep(st.get("prog"), st.get("as"), st.get("conn"),
                 ["OP_SEQUENCE", "OP_PUTFH", "OP_OPEN"])]
    ss = [{"args": dict({f"ops[0].{k}": v for k, v in SEQ_ARGS.items()},
                        **{"ops[2].share_access": 3,
                           "ops[2].share_deny": 0,
                           "ops[2].openhow.opentype": "OPEN4_NOCREATE",
                           "ops[2].claim.claim": "CLAIM_FH",
                           "ops[2].owner.owner": "$" + slot})}]
    insert_steps(harness, sd, need, hs, ss)
    hit = sorted({x for x in ops_at[need] if x and needs_open_stateid(T, x)})
    fixes.append(f"put a SEQUENCE+PUTFH+OPEN(CLAIM_FH) step in front of steps[{need}] "
                 f"- {hit} uses the stateid an OPEN gives and there was no OPEN "
                 f"in front (the later step numbers were pushed by 1)")
    harness["steps_changed"] = list(harness.get("steps_changed") or []) + \
        [f"inserted an OPEN step (the stateid of {hit})"]


def add_fh_identity(harness, fixes):
    ids = list(harness.get("identity") or [])
    if any((i or {}).get("src") == "in_export" for i in ids):
        return
    ids.append({"name": "fh_owner",
                "caller_name": LAB.get("caller_name") or "nfs-client",
                "src": "in_export", "port": "privileged"})
    harness["identity"] = ids
    fixes.append("there was no identity to take a handle (src=in_export), so fh_owner was put in - "
                 "MOUNT only gives a handle inside the export (the sending steps are unchanged)")


def add_session(T, harness, sd, fixes):
    steps = harness.get("steps") or []
    have = {o.get("op") for st in steps for o in (st.get("ops") or [])}
    tgt = None
    for st in steps:
        if not st.get("ops"):
            continue
        minor = S.nfs4_minor(st.get("prog") or "")
        if minor >= 1 and "OP_CREATE_SESSION" not in have:
            tgt = st
            break
        if minor == 0 and "OP_SETCLIENTID" not in have and \
                any(o.get("op") in NEEDS_CLIENTID_40 for o in st["ops"]):
            tgt = st
            break
    if tgt is None:
        return
    rc_here = any("OP_RECLAIM_COMPLETE" in [(o or {}).get("op")
                                            for o in (st.get("ops") or [])]
                  and st.get("conn") == tgt.get("conn") for st in steps)
    slot = None
    if S.nfs4_minor(tgt.get("prog") or "") == 0:
        slot = (sorted(harness.get("slots") or []) or [None])[0]
        if slot is None:
            slot = "session_owner"
            harness["slots"] = list(harness.get("slots") or []) + [slot]
            sd.setdefault("slots", {})[slot] = slot.encode().hex()
    hs, ss = session_steps(tgt.get("prog"), tgt.get("as"), tgt.get("conn"),
                           harness.get("cand_id") or "x", slot,
                           reclaim=not rc_here)
    insert_steps(harness, sd, 0, hs, ss)
    k = len(hs)
    what = ("EXCHANGE_ID→CREATE_SESSION→SEQUENCE+RECLAIM_COMPLETE" if k == 3
            else "EXCHANGE_ID->CREATE_SESSION (the generated output wrote RECLAIM_COMPLETE)"
            if S.nfs4_minor(tgt.get("prog") or "") >= 1
            else "SETCLIENTID→SETCLIENTID_CONFIRM")
    fixes.append(f"put the {k} session-setup steps ({what}) in front - the later step numbers were "
                 f"pushed by {k} (repeat_blocks and contend included)")
    harness["steps_changed"] = list(harness.get("steps_changed") or []) + \
        [f"put {k} session-setup steps in front ({what})"]


def move_step(harness, sd, frm, to, fixes, why=""):
    st = list(harness.get("steps") or [])
    ss = list(sd.get("steps") or [])
    n = len(st)
    if not (0 <= frm < n) or not (0 <= to < n) or frm == to or len(ss) != n:
        return False
    order = [i for i in range(n) if i != frm]
    order.insert(to if to < frm else to, frm)
    m = {old_i: new_i for new_i, old_i in enumerate(order)}
    harness["steps"] = [st[i] for i in order]
    sd["steps"] = [ss[i] for i in order]

    def mv(x):
        return m.get(x, x) if isinstance(x, int) else x

    for _o in (harness.get("oracle") or []):
        _c = _o.get("control") or {}
        if isinstance(_c.get("step"), int):
            _c["step"] = mv(_c["step"])
    for rb in harness.get("repeat_blocks") or []:
        _f, _t = mv(rb.get("from")), mv(rb.get("to"))
        rb["from"], rb["to"] = min(_f, _t), max(_f, _t)
    for c in harness.get("contend") or []:
        if isinstance(c.get("at"), int):
            c["at"] = mv(c["at"])
    if fixes is not None:
        fixes.append(f"moved steps[{frm}] to steps[{to}] - {why}c)")
    return True


def unwedge_overlap(harness, sd, fixes):
    for _ in range(8):
        st = harness.get("steps") or []
        by = {}
        for i, s0 in enumerate(st):
            if s0.get("overlap"):
                by.setdefault(s0["overlap"], []).append(i)
        moved = False
        for lab, ix in by.items():
            if len(ix) < 2:
                continue
            mid = [j for j in range(min(ix), max(ix))
                   if j not in ix and (st[j].get("action") or "").strip()]
            if not mid:
                continue
            if move_step(harness, sd, mid[0], max(ix), fixes,
                         why=f"it is a connection-action step in the middle of the overlap {lab!r} group - "
                             f"an action step cannot be sent together, so the group breaks up"):
                moved = True
                break
        if not moved:
            return


def fill_teardown_block(T, R, harness, sd, fixes):
    ok_procs, ok_ops = set(), set()
    for key in (R.get("teardown_ok") or {}).get("procs") or []:
        try:
            ok_procs.add(S.canon(T, key))
        except Exception:
            ok_procs.add(key)
    ok_ops = set((R.get("teardown_ok") or {}).get("ops") or [])
    wipe = {}
    for key in (R.get("clears_host_state") or {}).get("procs") or []:
        if ":" in key:
            wipe[key.split(":", 1)[0]] = key
    tds = list(harness.get("teardown") or [])
    sds = list(sd.get("teardown") or [])
    keep_h, keep_s, dropped = [], [], []
    for i, td in enumerate(tds):
        key = f"{td.get('prog')}:{td.get('proc')}"
        try:
            kc = S.canon(T, key)
        except Exception:
            kc = key
        _ops = {str(o.get("op")) for o in (td.get("ops") or [])}
        if kc in ok_procs or (_ops & ok_ops):
            keep_h.append(td)
            keep_s.append(sds[i] if i < len(sds) else {"args": {}})
        else:
            dropped.append(key + ("+" + ",".join(sorted(_ops)) if _ops else ""))
    def _slotvals(entries):
        out = set()
        for e in entries or []:
            for v in (e.get("args") or {}).values():
                if isinstance(v, str) and v.startswith("$"):
                    out.add(v)
        return out

    if not (_slotvals(sd.get("steps")) - _slotvals(keep_s)):
        if dropped:
            harness["teardown"] = keep_h
            sd["teardown"] = keep_s
            fixes.append("took a step that is not a cleanup procedure out of teardown "
                         + " · ".join(dropped) + "")
        return
    used = {}
    for st in harness.get("steps") or []:
        if st.get("as") and st.get("conn"):
            used.setdefault(st["as"], (st.get("prog"), st.get("conn")))
    added = []
    for host, (prog, conn) in used.items():
        progs = {str(s.get("prog")) for s in (harness.get("steps") or [])
                 if s.get("as") == host and s.get("prog")}
        has_wipe = any(t.get("as") == host
                       and (f"{t.get('prog')}:{t.get('proc')}" in wipe.values()
                            or (ok_ops & {str(o.get("op"))
                                          for o in (t.get("ops") or [])}))
                       for t in keep_h)
        if has_wipe:
            continue
        _nlm = sorted(p for p in progs if str(p).startswith("nlm") and p in wipe)
        _v4 = sorted(p for p in progs if str(p).startswith("nfs4.")
                     and p not in ("nfs4.0",) and not str(p).endswith("-cb"))
        if _nlm:
            _k = wipe[_nlm[-1]]
            keep_h.append({"prog": _k.split(":", 1)[0], "proc": _k.split(":", 1)[1],
                           "as": host, "conn": conn})
            keep_s.append({"args": {"state": 0}})
            added.append(f"{_k}(as {host})")
        elif _v4 and "OP_DESTROY_CLIENTID" in ok_ops:
            keep_h.append({"prog": _v4[-1], "proc": "COMPOUND", "as": host,
                           "conn": conn, "ops": [{"op": "OP_DESTROY_CLIENTID"}]})
            keep_s.append({"args": {}})
            added.append(f"{_v4[-1]}:OP_DESTROY_CLIENTID(as {host})")
    if dropped or added:
        harness["teardown"] = keep_h
        sd["teardown"] = keep_s
        if dropped:
            fixes.append("took a step that is not a cleanup procedure out of teardown "
                         + " · ".join(dropped) + "")
        if added:
            fixes.append("appended the declared 'clear everything' to teardown "
                         + " · ".join(added) + " - leaving the state of the identities "
                         "steps used contaminates the next execution of the same boot)")


def build(rec, g, T, R, byfn=None, rows=None, src=None, undriv=None,
          approved_order=None):
    h = rec["hypothesis"]
    trigger_point, expected_order = checked_order(rec, g, approved_order)
    trig = [s for s in (h.get("trigger") or []) if s.get("how") == "rpc"]
    dropped_local = [s for s in (h.get("trigger") or []) if s.get("how") != "rpc"]
    gsteps = g.get("steps") or []
    for block in ("steps", "teardown", "contend"):
        for index, step in enumerate(g.get(block) or []):
            normalize_nullable_step(step, f"{block}[{index}]")
    if not gsteps:
        raise S.Bad("steps is empty - there is not one RPC to send")
    card = rec.get("card") or {}
    sketch = card.get("request_sketch") or []
    if gap := callback_language_gap(sketch):
        raise S.Bad(gap)
    request_indexes = request_step_indexes(sketch, gsteps) if sketch else list(range(len(gsteps)))
    card_by_generated = {gidx: cidx for cidx, gidx in enumerate(request_indexes)}
    for cidx, gidx in enumerate(request_indexes):
        if _transport_step(sketch[cidx]) and not str(gsteps[gidx].get("action") or ""):
            raise S.Bad("harness language cannot express the declared transport step without a connection action")
    del _FIX[:]
    check_contention(rec, g)
    check_overlap_binds(g)
    eff = []
    wrapped = []
    fixes = list(_FIX)
    for i, gs in enumerate(gsteps):
        normalize_wire_step(gs, f"steps[{i}]")
        normalize_raw_ops(gs, f"steps[{i}]")
        t = trig[i] if i < len(trig) else {}
        act = (gs.get("action") or "").strip()
        prog = (gs.get("prog") or "").strip() or t.get("prog")
        prog = normalize_program_alias(prog, gs)
        gs["prog"] = prog
        proc = normalize_proc_label((gs.get("proc") or "").strip() or t.get("proc"))
        gs["proc"] = proc
        if act:
            if act not in S.CONN_ACTIONS:
                raise S.Bad(f"steps[{i}]: unknown connection action {act!r} "
                            f"(the ones it knows are {list(S.CONN_ACTIONS)})")
            eff.append({"prog": prog, "proc": None, "action": act})
            continue
        if not prog or not proc:
            raise S.Bad(f"steps[{i}]: prog and proc are missing - the record's trigger did not write "
                        f"that either, so you have to write which RPC it is")
        if wrap_op(prog, proc, gs):
            wrapped.append(f"steps[{i}] {prog}:{proc} → COMPOUND ops=[{proc.upper()}]")
            proc = "COMPOUND"
        if not str(gs.get("expect_reply") or "").strip():
            _ok = ok_status(T, prog, proc)
            if _ok:
                gs["expect_reply"] = _ok
                fixes.append(f"steps[{i}]: `expect_reply` was missing, so {_ok} (no rpc error) was taken "
                             f"as the default - if another status is expected, the generated output has to write it")
        gs.pop("expect", None)
        eff.append({"prog": prog, "proc": proc})

    if sketch:
        for i, (want, gi) in enumerate(zip(sketch, request_indexes)):
            got, e = gsteps[gi], eff[gi]
            want_prog = str(want.get("program") or "").strip().upper()
            want_version = str(want.get("version") or "").strip()
            want_proc = str(want.get("procedure") or "").strip().upper()
            want_op = str(want.get("op") or "").strip().upper()
            request = str(want.get("request") or "").lower()
            if e.get("action"):
                if callback_reply_action_matches(want, e["action"], e.get("prog")):
                    continue
                if transport_action_matches(want, e["action"]):
                    continue
                if not any(x in request for x in ("wait", "timer", "expiry", "grace", "gc")):
                    raise S.Bad(f"steps[{gi}] changes the S1 remote request into the local action "
                                f"{e['action']!r}")
                continue
            if _transport_step(want):
                raise S.Bad("harness language cannot express the declared transport step as an RPC; "
                            "use a matching connection action")
            got_prog = str(e.get("prog") or "").upper()
            got_proc = str(e.get("proc") or "").upper()
            if want_prog and not card_program_matches(want_prog, want_version, got_prog):
                raise S.Bad(f"steps[{i}] changes the S1 program {want_prog!r} to {got_prog!r}")
            want_ops = _declared_ops(want)
            if want_ops:
                missing = missing_declared_ops(want, got)
                if missing:
                    raise S.Bad(f"steps[{gi}] omits immutable S1 NFSv4 ops {missing!r}")
            elif want_proc and not _proc_matches(want_proc, got_proc):
                raise S.Bad(f"steps[{i}] changes the S1 procedure {want_proc!r} to {got_proc!r}")
    for i, gs in enumerate(gsteps):
        if eff[i].get("action"):
            if gs.get("ops") or (gs.get("args") or []):
                raise S.Bad(f"steps[{i}]: a connection-action step carries no ops or args")
            continue
        if gs.get("ops") and eff[i]["proc"] != "COMPOUND":
            raise S.Bad(f"steps[{i}]: if it carries `ops`, proc has to be COMPOUND "
                        f"(got {eff[i]['prog']}:{eff[i]['proc']}). The OP_* of NFSv4 "
                        f"are **operations inside a COMPOUND** - set the step's proc to "
                        f"COMPOUND and put that op in ops")
        if eff[i]["proc"] == "COMPOUND" and not gs.get("ops"):
            raise S.Bad(f"steps[{i}]: it is COMPOUND but has no `ops` - an empty COMPOUND has "
                        f"nothing to send")
    steps_changed = [
        f"steps[{i}] {trig[i].get('prog')}:{trig[i].get('proc')} → "
        + (f"<{e['action']}> {e['prog'] or ''}".strip() if e.get("action")
           else f"{e['prog']}:{e['proc']}")
        for i, e in enumerate(eff)
        if i < len(trig) and (e.get("action") or
                              (e["prog"], e["proc"]) != (trig[i].get("prog"),
                                                         trig[i].get("proc")))]
    if len(eff) != len(trig):
        steps_changed.append(f"steps {len(trig)} -> {len(eff)}")
    for _blk in ("teardown", "contend"):
        for i, t in enumerate(g.get(_blk) or []):
            normalize_wire_step(t, f"{_blk}[{i}]")
            normalize_raw_ops(t, f"{_blk}[{i}]")
            if wrap_op(t.get("prog"), t.get("proc"), t):
                wrapped.append(f"{_blk}[{i}] {t.get('prog')}:{t.get('proc')} → "
                               f"COMPOUND ops=[{str(t.get('proc')).upper()}]")
                t["proc"] = "COMPOUND"
    if wrapped:
        fixes += wrapped
        steps_changed += wrapped
    add_session_ops(T, [("steps", i, e.get("prog"), gs)
                        for i, (e, gs) in enumerate(zip(eff, gsteps))]
                    + [(b, i, t.get("prog"), t)
                       for b in ("teardown", "contend")
                       for i, t in enumerate(g.get(b) or [])], g, fixes)
    slots = list(g.get("slots") or [])
    sd_steps = []
    dropped_fields = []
    for i, (t, gs) in enumerate(zip(eff, gsteps)):
        if t.get("action"):
            sd_steps.append({"args": {}})
            continue
        args = fix_args(T, R, t.get("prog"), t.get("proc"), gs.get("args"),
                        gs.get("ops"), slots,
                        set(), f"steps[{i}]", fixes,
                        rec["cand_id"], ident=gs.get("as"),
                        dropped_out=dropped_fields)
        gs["args"] = [{"path": k, "value": v} for k, v in args.items()]
        sd_steps.append({"args": args})
    path_gate_bindings = []
    path_gates = checked_path_gates(
        card, gsteps, sd_steps, path_gate_bindings, T, R, request_indexes,
        dropped_fields=dropped_fields, builder_fixes=fixes)

    def mk_step(t, s, index):
        cidx = card_by_generated.get(index)
        card_step = ((sketch[cidx] or {}).get("step") if cidx is not None else None)
        if t.get("action"):
            out = {"action": t["action"], "as": s.get("as"),
                   "conn": s.get("conn"),
                   **({"card_step": card_step} if card_step is not None else {}),
                   "expect_reply": s.get("expect_reply") or "",
                   "passes": sorted({int(x) for x in s.get("passes") or []})}
            out["gate_fields"] = list(s.get("gate_fields") or [])
            if t.get("prog"):
                out["prog"] = t["prog"]
            if s.get("repeat") and int(s["repeat"]) > 1:
                out["repeat"] = int(s["repeat"])
            if t["action"] == "wait":
                out["repeat"] = max(1, int(s.get("repeat") or 1))
            return out
        out = {"prog": t.get("prog"), "proc": t.get("proc"),
               "as": s.get("as"), "conn": s.get("conn"),
               "card_step": card_step}
        if s.get("auth") and s["auth"] != "sys":
            out["auth"] = s["auth"]
            if s.get("gss_token"):
                out["gss_token"] = s["gss_token"]
        out["expect_reply"] = s.get("expect_reply") or ""
        out["passes"] = sorted({int(x) for x in s.get("passes") or []})
        out["gate_fields"] = list(s.get("gate_fields") or [])
        if s.get("overlap"):
            out["overlap"] = s["overlap"]
        if s.get("repeat") and int(s["repeat"]) > 1:
            out["repeat"] = int(s["repeat"])
        if s.get("ops"):
            out["ops"] = [output_op(o) for o in s["ops"]]
        if s.get("wire"):
            out["wire"] = dict(s["wire"])
        return out

    loc = h.get("location") or {}
    targets = reach_targets(h, byfn or {}, rows or [], undriv)
    trigger_fn = trigger_point.get("function")
    if trigger_fn and trigger_fn not in {row.get("fn") for row in targets}:
        trigger_file = (trigger_point.get("file") or byfn.get(trigger_fn)
                        or source_file_for_fn(SOURCE, trigger_fn,
                                              hints=(loc.get("file"),)))
        targets.append({"fn": trigger_fn, "file": trigger_file,
                        "why": "immutable S1 trigger_point",
                        **({"note": "not in the S0 map"}
                           if trigger_file and trigger_fn not in byfn else {})})

    order_paths = (expected_order.values() if isinstance(expected_order, dict)
                   else [expected_order])
    order_functions = list(dict.fromkeys(fn for path in order_paths for fn in path))
    order_files = {}
    order_locations = {}
    for fn in order_functions:
        file_name = byfn.get(fn) or source_file_for_fn(
            SOURCE, fn, hints=(loc.get("file"), trigger_point.get("file")))
        if file_name:
            order_files[fn] = file_name
        surface_row = next((row for row in (rows or []) if row.get("fn") == fn), None)
        if surface_row:
            order_locations[fn] = {"file": surface_row.get("file"),
                                   "line": surface_row.get("line")}
        elif file_name:
            source_row = next(((start, end) for name, start, end in
                               _source_ranges(SOURCE, file_name) if name == fn), None)
            if source_row:
                order_locations[fn] = {"file": file_name,
                                       "line": list(source_row),
                                       "note": "not in the S0 map"}

    oracle = pick_oracle(rec, g)
    validate_oracle_target_symbols(oracle)
    harness = {
        "cand_id": rec["cand_id"],
        "class": h.get("class"),
        "run": {"builder": (rec.get("run") or {}).get("builder"),
                "map_version": (rec.get("fact") or {}).get("map_version"),
                "fact": (rec.get("fact") or None),
                "from": str(src) if src else None,
                **PROV.stamp()},
        "target": h.get("location"),
        "trigger_point": trigger_point,
        "path_gates": path_gates,
        "path_gate_bindings": path_gate_bindings,
        "harness_language_missing": [row for row in path_gate_bindings
                                     if row["status"] == "harness language missing"],
        "preconditions": card.get("preconditions") or [],
        "expected_order": expected_order,
        "expected_order_files": order_files,
        "expected_order_locations": order_locations,
        "gate": (rec.get("fact") or {}).get("gate"),
        "reach_targets": targets,
        "oracle": oracle,
        "needs": {"export": LAB["export"], "file": LAB["file"], "fh": g["fh"],
                  "auth": LAB["auth"]},
        "identity": g.get("identity") or [],
        "slots": list(slots),
        **({"trigger_dropped": [{"how": s.get("how"), "path": s.get("path"),
                                 "note": s.get("note")} for s in dropped_local]}
           if dropped_local else {}),
        **({"steps_changed": steps_changed} if steps_changed else {}),
        "steps": [mk_step(t, s, i) for i, (t, s) in enumerate(zip(eff, gsteps))],
        "teardown": [{"prog": t.get("prog"), "proc": t.get("proc"),
                      "as": t.get("as"), "conn": t.get("conn"),
                     **({"ops": [output_op(o, include_expect=False)
                                  for o in t["ops"]]} if t.get("ops") else {}),
                     **({"wire": dict(t["wire"])} if t.get("wire") else {})}
                     for t in (g.get("teardown") or [])],
        "repeat_blocks": [{"from": int(rb["from"]), "to": int(rb["to"]),
                           "times": int(rb["times"]), "why": rb.get("why")}
                          for rb in (g.get("repeat_blocks") or [])],
        "contend": [{"prog": c.get("prog"), "proc": c.get("proc"),
                     "as": c.get("as"), "conn": c.get("conn"),
                     "at": int(c.get("at")) if str(c.get("at", "")).strip() != "" else None,
                     "why": c.get("why"),
                     "expect_reply": c.get("expect_reply") or "",
                     **({"repeat": int(c["repeat"])}
                        if c.get("repeat") and int(c["repeat"]) > 1 else {}),
                     **({"ops": [output_op(o, include_expect=False)
                                  for o in c["ops"]]} if c.get("ops") else {}),
                     **({"wire": dict(c["wire"])} if c.get("wire") else {})}
                    for c in (g.get("contend") or [])],
    }
    sd = {
        "cand_id": rec["cand_id"],
        "slots": {},
        "steps": sd_steps,
        "teardown": [],
        "contend": [{"args": fix_args(T, R, c.get("prog"), c.get("proc"),
                                      c.get("args"), c.get("ops"), slots,
                                      set(),
                                      f"contend[{i}]", fixes, rec["cand_id"],
                                      ident=c.get("as"))}
                    for i, c in enumerate(g.get("contend") or [])],
    }

    def sync_slots():
        harness["slots"] = list(dict.fromkeys(list(harness.get("slots") or [])
                                              + slots))
        sd["slots"] = {n: n.encode().hex() for n in harness["slots"]}

    sync_slots()
    add_session(T, harness, sd, fixes)
    add_open(T, harness, sd, fixes)
    add_reclaim(T, harness, sd, fixes)
    derived = check_server_state_order(R, harness)
    add_fh_identity(harness, fixes)
    for i, t in enumerate(g.get("teardown") or []):
        a = fix_args(T, R, t.get("prog"), t.get("proc"), t.get("args"),
                     t.get("ops"), slots,
                     set(), f"teardown[{i}]", fixes,
                     rec["cand_id"], ident=t.get("as"))
        if not t.get("ops"):
            fill_teardown(T, R, t.get("prog"), t.get("proc"), a,
                          [st["args"] for st in sd["steps"]], derived,
                          f"teardown[{i}]")
        sd["teardown"].append({"args": a})
    if derived:
        sd["derived"] = derived
    unwedge_overlap(harness, sd, fixes)
    fill_teardown_block(T, R, harness, sd, fixes)
    sync_slots()
    if not (harness.get("reach_targets") or []):
        raise S.Bad("reach_targets is missing - which function the defect is in cannot be told. "
                    "S4's verdict could not count a 'target', so it is not accepted")
    _ctl = CONTROL.controls_of(harness)
    _absent = list(CONTROL.control_absent(harness))
    for _c in _absent:
        _c.setdefault("mode", "cannot")
    if _ctl:
        _cs, _what = CONTROL.control_seed(harness, sd)
        _a = json.dumps({k: v for k, v in _cs.items() if k != "_control"},
                        sort_keys=True, ensure_ascii=False)
        _b = json.dumps(sd, sort_keys=True, ensure_ascii=False)
        if _a == _b:
            _absent.append({"kind": "·".join(sorted({str(o.get("kind"))
                                                     for o in _ctl})),
                            "mode": "invalid",
                            "why": ("the control request is byte for byte the same as the trigger seed "
                                    "(what was changed: "
                                    + (" · ".join(_what)[:160] or "nothing") + ")")})
            for _o in (harness.get("oracle") or []):
                if _o.get("control"):
                    _o["control"] = {"cannot": ": it was byte for byte the same as the trigger, so it "
                                               "was dropped"}
            _ctl = []
        else:
            harness["control_declared"] = {"kinds": sorted({o.get("kind")
                                                            for o in _ctl}),
                                           "changes": _what}
    if not _ctl and not _absent:
        _absent = [{"kind": "·".join(sorted({str(o.get("kind"))
                                             for o in (harness.get("oracle")
                                                       or [])})) or "none",
                    "mode": "silent",
                    "why": "the generation did not write a control"}]
    if _absent:
        harness["control_absent"] = _absent
    if LEAK.specs_of(harness):
        if not (harness.get("reach_targets") or []):
            raise S.Bad("it is a leak oracle but reach_targets is missing - which function the leak "
                        "goes through cannot be told")
        if not str((LEAK.specs_of(harness)[0]).get("spec") or "").strip():
            raise S.Bad("the leak oracle has no basis (spec) - which allocation is not freed, and why, "
                        "has to be written")
    if fixes:
        harness["notes"] = (harness.get("notes") or []) + fixes
    return harness, sd


def _other_rows(path, recs):
    out = []
    try:
        for l in pathlib.Path(path).read_text().splitlines():
            if not l.strip():
                continue
            try:
                r = json.loads(l)
            except ValueError:
                continue
            if r.get("cand_id") not in recs:
                out.append(r)
    except OSError:
        pass
    return out


def _call_meta(gf):
    q = pathlib.Path(gf).parent / "call" / pathlib.Path(gf).name
    try:
        return json.loads(q.read_text())
    except Exception:
        return None


def _retire(root, cid, why):
    import datetime as _dt
    ts = _dt.datetime.now().astimezone().strftime("%Y%m%dT%H%M%SZ")
    adir = root / "harness" / "attempts"
    adir.mkdir(parents=True, exist_ok=True)
    hp = root / "harness" / f"{cid}.json"
    if hp.exists():
        hp.replace(adir / f"{cid}.{ts}.{why}.json")
    sp = root / "seeds" / cid
    if sp.is_dir():
        dst = adir / f"{cid}.{ts}.{why}.seeds"
        try:
            sp.replace(dst)
        except OSError:
            shutil.move(str(sp), str(dst))


def _pinned_static_errors(root, cid, T, R):
    hp = root / "harness" / "pinned" / f"{cid}.json"
    sp = root / "harness" / "pinned" / "seeds" / cid / "0001.json"
    if not hp.is_file() or not sp.is_file():
        return ["the pinned harness or seed is missing"]
    try:
        harness = json.loads(hp.read_text())
        seed = json.loads(sp.read_text())
        return S.check(T, R, harness, seed)
    except Exception as exc:
        return [f"the pinned material could not be checked: {type(exc).__name__}: {exc}"]


def main(argv):
    import datetime
    import shutil
    if len(argv) < 4:
        sys.exit("usage: build_harness.py FOR_S2.jsonl GEN_DIR OUT_ROOT")
    src, gdir, root = pathlib.Path(argv[1]), pathlib.Path(argv[2]), pathlib.Path(argv[3])
    T, R = S.load()
    byfn, rows = load_surface()
    undriv = load_async()
    if not rows:
        print(f"  !! {SURFACE} is missing - reach_targets cannot be filled", file=sys.stderr)
    recs = {}
    for l in src.read_text().splitlines():
        if l.strip():
            r = json.loads(l)
            recs[r["cand_id"]] = r
    _CAND = re.compile(r"^(?:[A-Za-z0-9]+-)?c\d+\.json$")
    made, failed, parked, not_run, pipeline_errors = [], [], [], [], []
    kept_pinned = []
    _skip_norec = []
    for gf in sorted(gdir.glob("*.json")):
        if not _CAND.match(gf.name):
            continue
        cid = gf.stem
        try:
            g = json.loads(gf.read_text())
            cid = g.get("cand_id") or gf.stem
            rec = recs.get(cid)
            if rec is None:
                _skip_norec.append(cid)
                continue
            unavailable = unavailable_programs(g)
            if unavailable:
                parked.append({
                    "cand_id": cid,
                    "class": (rec.get("hypothesis") or {}).get("class"),
                    "kernels_needed": [],
                    "why": "program_unavailable_in_lab",
                    "programs": unavailable,
                    "oracle_kinds": [],
                    "rec": rec,
                    "call": _call_meta(gf),
                    "detail": ("The generated request names a program the lab does not run: "
                               + ", ".join(unavailable)
                               + ". It is held back symmetrically, not treated as negative evidence."),
                })
                continue
            _or = g.get("oracle") or {}
            _kind = (_or.get("kind") or "sanitizer").strip().lower()
            if _kind == "none":
                _w5 = _or.get("no_oracle_why") or {}
                _miss = [k for k in NOOR.KINDS
                         if not str(_w5.get(k) or "").strip()]
                if _miss:
                    raise S.Bad(
                        f"oracle.kind=none but a refusal reason is empty: "
                        f"{', '.join(_miss)}. For both kinds (sanitizer · leak), write **one line on why it does not work** "
                        f"in `oracle.no_oracle_why` - a machine compares that reason with "
                        f"the lab measurements")
                _con = NOOR.check(rec, _w5, T, os.environ.get("KERNEL", "kasan"))
                if _con:
                    raise S.Bad(
                        "the reason for oracle.kind=none **disagrees with the lab measurements** - "
                        + " / ".join(f"[{c['kind']}] written: {c['claim']} -> "
                                     f"measured: {c['fact']} ({c['why']})"
                                     for c in _con)
                        + ". Look at the kinds that disagree again, and if one can be used, write it "
                          "as that oracle. If it still does not work, write **a reason that does not "
                          "argue with the measurements**")
            _san = (_or.get("sanitizer") or "").strip().lower()
            _owhy = (_or.get("why") or "")[:400] or "no reason was written"
            if _kind == "none" or (_kind == "sanitizer" and _san == "none"):
                _gap = harness_language_gap(rec, g)
                parked.append({
                    "cand_id": cid,
                    "class": (rec.get("hypothesis") or {}).get("class"),
                    "kernels_needed": [],
                    "why": "harness_language_inexpressible" if _gap else "s2_says_no_oracle",
                    **({"missing_capability": _gap} if _gap else {}),
                    "oracle_kinds": [],
                    "rec": rec,
                    "no_oracle_why": _or.get("no_oracle_why") or {},
                    "facts_checked": NOOR.facts(
                        os.environ.get("KERNEL", "kasan")),
                    "call": _call_meta(gf),
                    "detail": (("S2 could not encode the requested remote input: " + _gap + ". "
                                if _gap else "")
                               + "S2 judged that this candidate cannot be seen **by either "
                              "kinds of oracle**: " + _owhy
                              + ". **It was not measured, and this is not a refutation**"),
                    "oracle": rec.get("oracle")})
                continue
            if _kind == "leak":
                pass
            elif _kind != "sanitizer":
                parked.append({
                    "cand_id": cid,
                    "class": (rec.get("hypothesis") or {}).get("class"),
                    "kernels_needed": [],
                    "why": "oracle_kind_no_runner",
                    "oracle_kinds": [_kind],
                    "rec": rec,
                    "detail": f"S2 picked the oracle kind `{_kind}`: " + _owhy
                              + ". This round's S4 judges **kernel reports only** "
                                "- there is no runner for that kind yet. **It was not "
                                "measured, and this is not a refutation**",
                    "oracle": rec.get("oracle")})
                continue
            approved = None
            jp = root / "out" / "judge" / f"{cid}.json"
            if jp.is_file():
                jd = json.loads(jp.read_text())
                answer = jd.get("answer") or {}
                if jd.get("valid") and (answer.get("expected_order") or {}).get("change"):
                    approved = answer["expected_order"]
            harness, sd = build(rec, g, T, R, byfn, rows, src=src, undriv=undriv,
                                approved_order=approved)
        except (S.Bad, xdr.XdrError) as e:
            why = f"{type(e).__name__}: {e}"
            gap = harness_language_gap(rec, g, why)
            card = rec.get("card") or rec.get("hypothesis") or {}
            callback_gap = callback_language_gap(
                card.get("request_sketch") or [])
            if callback_gap:
                parked.append({"cand_id": cid,
                               "class": (rec.get("hypothesis") or {}).get("class"),
                               "kernels_needed": [],
                               "why": "harness_language_inexpressible",
                               "missing_capability": callback_gap,
                               "oracle_kinds": [],
                               "rec": rec, "call": _call_meta(gf),
                               "detail": callback_gap +
                               ". It was not measured and is not negative evidence."})
            else:
                failed.append((cid, why, gap))
            continue
        except Exception as e:
            pipeline_errors.append((cid, type(e).__name__, str(e), traceback.format_exc()))
            continue
        warn = []
        try:
            bad = S.check(T, R, harness, sd, warn_out=warn)
        except Exception as e:
            pipeline_errors.append((cid, type(e).__name__, str(e), traceback.format_exc()))
            continue
        notes = [w[len("note: "):] for w in warn if w.startswith("note: ")]
        hard = [w for w in warn if not w.startswith("note: ")]
        if hard:
            harness["limits"] = [{"kind": "concurrency_inexpressible", "why": w}
                                 for w in hard]
        if notes:
            harness["notes"] = (harness.get("notes") or []) + notes
        if hard:
            not_run.append({
                "cand_id": cid, "stage": "s2", "verdict": "not_run",
                "run_state": "not run", "kind": "concurrency_inexpressible",
                "why": "; ".join(hard), "limits": harness["limits"],
                "rec": rec, "call": _call_meta(gf),
                "detail": ("S2's static harness check found that every overlapping request is "
                           "NLM while lockd has one service thread. It is recorded, not sent to "
                           "S3, and is not negative evidence."),
            })
            continue
        if bad:
            why = f"{len(bad)} checks: " + " | ".join(bad[:3])
            failed.append((cid, why, harness_language_gap(rec, g, why)))
            continue
        hp = root / "harness" / f"{cid}.json"
        sp = root / "seeds" / cid / "0001.json"
        hp.parent.mkdir(parents=True, exist_ok=True)
        sp.parent.mkdir(parents=True, exist_ok=True)
        ht = json.dumps(harness, ensure_ascii=False, indent=1) + chr(10)
        st = json.dumps(sd, ensure_ascii=False, indent=1) + chr(10)
        pin = root / "harness" / "pinned" / f"{cid}.json"
        if pin.is_file():
            pin_bad = _pinned_static_errors(root, cid, T, R)
            if not pin_bad:
                alt = root / "harness" / "alt" / f"{cid}.json"
                alt.parent.mkdir(parents=True, exist_ok=True)
                alt.write_text(ht)
                (root / "harness/alt/seeds" / cid).mkdir(parents=True, exist_ok=True)
                _asp = root / "harness/alt/seeds" / cid / "0001.json"
                _asp.parent.mkdir(parents=True, exist_ok=True)
                _asp.write_text(st)
                hp.write_text(pin.read_text())
                ps = root / "harness/pinned/seeds" / cid / "0001.json"
                if ps.is_file():
                    sp.parent.mkdir(parents=True, exist_ok=True)
                    sp.write_text(ps.read_text())
                kept_pinned.append(cid)
                made.append(cid)
                continue
            if hp.exists():
                _retire(root, cid, "pinned_static_rejection")
            harness["notes"] = (harness.get("notes") or []) + [
                "the pinned report-producing harness is preserved under harness/pinned, but is no "
                "longer selected because the current static checker rejected it: "
                + " | ".join(pin_bad[:2])]
        if hp.is_file() and hp.read_text() != ht:
            _retire(root, cid, "regenerated")
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(ht)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(st)
        made.append(cid)
    bdir = root / "out" / "build"
    bdir.mkdir(parents=True, exist_ok=True)
    for cid in made:
        f = bdir / f"{cid}.json"
        if f.exists():
            f.unlink()
    for cid, why, gap in failed:
        hp = root / "harness" / f"{cid}.json"
        pin = root / "harness/pinned" / f"{cid}.json"
        if hp.exists() and (not pin.is_file()
                            or _pinned_static_errors(root, cid, T, R)):
            _retire(root, cid, "build_rejected")
        (bdir / f"{cid}.json").write_text(json.dumps(
            {"cand_id": cid, "stage": "build", "why": why,
             "category": "harness_language_inexpressible" if gap else "static_rejection",
             **({"missing_capability": gap} if gap else {}),
             "at": datetime.datetime.now().astimezone().isoformat(),
             **PROV.stamp()}, ensure_ascii=False, indent=1) + "\n")
    pdir = root / "out" / "pipeline_error"
    pdir.mkdir(parents=True, exist_ok=True)
    completed = (set(made) | {c for c, *_ in failed}
                 | {r["cand_id"] for r in parked} | {r["cand_id"] for r in not_run})
    for cid in completed:
        (pdir / f"{cid}.json").unlink(missing_ok=True)
    for cid, error_type, why, tb in pipeline_errors:
        (bdir / f"{cid}.json").unlink(missing_ok=True)
        hp = root / "harness" / f"{cid}.json"
        if hp.exists() and not (root / "harness/pinned" / f"{cid}.json").is_file():
            _retire(root, cid, "pipeline_error")
        (pdir / f"{cid}.json").write_text(json.dumps(
            {"cand_id": cid, "stage": "build", "kind": "pipeline_error",
             "error_type": error_type, "why": why, "traceback": tb,
             "at": datetime.datetime.now().astimezone().isoformat(),
             **PROV.stamp()}, ensure_ascii=False, indent=1) + "\n")
    if parked:
        pk = root / "parked" / "parked.jsonl"
        pk.parent.mkdir(parents=True, exist_ok=True)
        ids = {r["cand_id"] for r in parked}
        old = []
        if pk.exists():
            for l in pk.read_text().splitlines():
                if not l.strip():
                    continue
                try:
                    r = json.loads(l)
                except ValueError:
                    continue
                if r.get("cand_id") not in ids:
                    old.append(r)
        pk.write_text("".join(json.dumps(r, ensure_ascii=False) + chr(10)
                              for r in old + parked))
        for cid in ids:
            hp = root / "harness" / f"{cid}.json"
            if hp.exists() and not (root / "harness/pinned"
                                    / f"{cid}.json").is_file():
                _retire(root, cid, "parked")
            bp = root / "out" / "build" / f"{cid}.json"
            if bp.exists():
                bp.unlink()
        print(f"  held back {len(parked)} (no oracle can see them, or there is no runner for "
              f"that kind): {sorted(ids)}")
    nr = root / "parked" / "not_run.jsonl"
    nr.parent.mkdir(parents=True, exist_ok=True)
    nr_ids = {r["cand_id"] for r in not_run}
    nr_old = _other_rows(nr, recs)
    if not_run or nr_old:
        nr.write_text("".join(json.dumps(r, ensure_ascii=False) + chr(10)
                              for r in nr_old + not_run))
    elif nr.exists():
        nr.unlink()
    for cid in nr_ids:
        hp = root / "harness" / f"{cid}.json"
        if hp.exists() and not (root / "harness/pinned" / f"{cid}.json").is_file():
            _retire(root, cid, "not_run")
        (root / "out/build" / f"{cid}.json").unlink(missing_ok=True)
    if not_run:
        print(f"  not run {len(not_run)} (concurrency_inexpressible at S2, before S3): "
              f"{sorted(nr_ids)}")
    seen = (set(made) | {c for c, *_ in failed} | {c for c, _, _, _ in pipeline_errors}
            | {r["cand_id"] for r in parked} | nr_ids)
    seen |= {p_.stem for p_ in (root / "out" / "build").glob("*.json")}
    gen_ids = {json.loads(f.read_text()).get("cand_id") or f.stem
               for f in gdir.glob("*.json") if f.name != "failures.jsonl"}
    whyf = {}
    fl = gdir / "failures.jsonl"
    if fl.exists():
        for l in fl.read_text().splitlines():
            if not l.strip():
                continue
            try:
                r = json.loads(l)
            except ValueError:
                continue
            if r.get("prompt"):
                whyf[r["prompt"]] = r
    gen_ids |= {f.stem for f in (root / "out" / "gen").glob("*.json")
                if f.name != "failures.jsonl"}
    _asked = root / "out" / "gen_prompts"
    _off = root.parent / "off_profile"
    lost = [c for c in sorted(recs)
            if c not in seen and c not in gen_ids
            and not (_off / f"{c}.json").is_file()
            and (not _asked.is_dir() or (_asked / f"{c}.md").is_file())]
    lf = root / "out" / "llm_failed.jsonl"
    lf.parent.mkdir(parents=True, exist_ok=True)
    if lost:
        rows = []
        for cid in lost:
            f = whyf.get(cid) or {}
            rows.append({"cand_id": cid,
                         "kind": f.get("kind") or "no_output",
                         "tries": f.get("of"),
                         "error": (f.get("error") or "")[:300],
                         "why": "the S2 generation got no response - **it is not held back, it was "
                                "not measured.** Calling again is enough",
                         "at": datetime.datetime.now().astimezone().isoformat()})
        _keep = _other_rows(lf, recs)
        lf.write_text("".join(json.dumps(r, ensure_ascii=False) + chr(10)
                              for r in _keep + rows))
        n_conn = sum(1 for r in rows if r["kind"] == "connection")
        print(f"  no response {len(rows)} (connection failed {n_conn}): {lost}"
              + (f" · the {len(_keep)} that were not in this input are left as they are" if _keep else ""))
    elif lf.exists():
        _keep = _other_rows(lf, recs)
        if _keep:
            lf.write_text("".join(json.dumps(r, ensure_ascii=False) + chr(10)
                                  for r in _keep))
        else:
            lf.unlink()
    if _skip_norec:
        print(f"  skipping the {len(_skip_norec)} answers for candidates that are not in this input "
              f"(it is not a refusal): {sorted(_skip_norec)[:8]}"
              + (" …" if len(_skip_norec) > 8 else ""))
    print(f"  generated {len(made)} harnesses and seeds: {made}")
    if kept_pinned:
        print(f" **the {len(kept_pinned)} harnesses that produced a target report are pinned** - they were not overwritten. "
              f"The regenerated answers are in harness/alt/: {kept_pinned}")
    if failed:
        print(f"  failed {len(failed)}")
        for cid, why, gap in failed:
            print(f"    {cid}: {why[:200]}"
                  + (f" [harness language missing: {gap}]" if gap else ""))
    if pipeline_errors:
        print(f"  !! pipeline errors {len(pipeline_errors)} - these are not static refusals and "
              "must not be sent back to the model")
        for cid, error_type, why, _ in pipeline_errors:
            print(f"    {cid}: {error_type}: {why[:200]}")
    if failed or pipeline_errors:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
