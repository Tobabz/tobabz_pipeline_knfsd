#!/usr/bin/env python3
import glob
import importlib.util
import json
import os
import pathlib
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xdr
import concurrency
import control_oracle as CONTROL

HERE = pathlib.Path(__file__).resolve().parent
S2 = HERE.parent
XDR_DIR = pathlib.Path(os.environ.get("XDR_DIR", S2 / "out" / "xdr"))
ROLES_FILE = pathlib.Path(os.environ.get("ROLES", S2 / "xdr" / "field_roles.json"))

HARNESS_FILLS = {"nonce", "handle", "handle_dir", "identity_host", "server_state"}
CONN_ACTIONS = ("open", "close", "reset", "reconnect",
                "listen", "await_callback", "wait")
AUTH_KINDS = ("", "sys", "null", "tls", "gss_init")
SEED_FILLS = {"identity_slot", "value", "fixed"}


def _lab_lockd_threads():
    import os
    p = pathlib.Path(os.environ.get("LAB_JSON", "")) if os.environ.get("LAB_JSON") \
        else (pathlib.Path(__file__).resolve().parent.parent.parent
              / "0_Pipeline_Preparation" / "lab.json")
    try:
        d = json.loads(p.read_text())
    except Exception:
        return None
    return ((d.get("server_concurrency") or {}).get("lockd_threads"))


def hex_why(v):
    s = str(v)
    head = s[:32] + ("…" if len(s) > 32 else "")
    if len(s) % 2 and all(c in "0123456789abcdefABCDEF" for c in s):
        return (f"the **length of the byte field value is odd** ({len(s)} characters, head {head!r}) - "
                f"two hex characters are one byte, so it has to be even. Decide the byte count and "
                f"write twice that many (4 bytes = \"41414141\")")
    return (f"the value of the byte field is not hex ({len(s)} characters, head {head!r}) - "
            f"4 bytes are written like \"41414141\"")


CONCUR_PRECOND = re.compile(
    r"concurrent|\brace\b|simultaneous|at least two|"
    r"another nfsd|another thread|in-?flight|"
    r"overlapping (?:request|rpc|call|compound|operation|send)", re.I)


def is_race(rec):
    h = (rec or {}).get("hypothesis") or {}
    if h.get("class") == "concurrency":
        return True
    pre = " ".join(f"{x.get('what') or ''} {x.get('why') or ''}"
                   for x in h.get("preconditions") or [])
    return bool(CONCUR_PRECOND.search(pre))


def hex_why(v):
    s = str(v)
    head = s[:32] + ("…" if len(s) > 32 else "")
    if len(s) % 2 and all(c in "0123456789abcdefABCDEF" for c in s):
        return (f"the **length of the byte field value is odd** ({len(s)} characters, head {head!r}) - "
                f"two hex characters are one byte, so it has to be even. Decide the byte count and "
                f"write twice that many (4 bytes = \"41414141\")")
    return (f"the value of the byte field is not hex ({len(s)} characters, head {head!r}) - "
            f"4 bytes are written like \"41414141\"")


def hex_why(v):
    s = str(v)
    head = s[:32] + ("…" if len(s) > 32 else "")
    if len(s) % 2 and all(c in "0123456789abcdefABCDEF" for c in s):
        return (f"the **length of the byte field value is odd** ({len(s)} characters, head {head!r}) - "
                f"two hex characters are one byte, so it has to be even. Decide the byte count and "
                f"write twice that many (4 bytes = \"41414141\")")
    return (f"the value of the byte field is not hex ({len(s)} characters, head {head!r}) - "
            f"4 bytes are written like \"41414141\"")


class Bad(Exception):
    pass


def canon(T, key):
    prog, proc = key.split(":", 1)
    return f"{prog}:{T.canon_proc(prog, proc)}"


def load():
    paths = sorted(str(p) for p in XDR_DIR.glob("*.json"))
    if not paths:
        raise Bad(f"{XDR_DIR} has no wire format table - generate it first with bin/xdr_tables.py")
    T = xdr.Tables(*paths)
    if not ROLES_FILE.exists():
        raise Bad(f"there is no role table: {ROLES_FILE}")
    R = json.loads(ROLES_FILE.read_text())
    idx = {}
    for key, m in R["procs"].items():
        try:
            idx[canon(T, key)] = m
        except (xdr.XdrError, ValueError):
            idx[key] = m
    R["_canon"] = idx
    return T, R


_REQUEST_COMPILER = None


def request_compiler():
    global _REQUEST_COMPILER
    if _REQUEST_COMPILER is None:
        runner_path = HERE.parents[1] / "3_LLM_Product_Testing" / "bin" / "run_harness.py"
        spec = importlib.util.spec_from_file_location("_seed_request_compiler", runner_path)
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        _REQUEST_COMPILER = runner.compile_harness_requests
    return _REQUEST_COMPILER


def compile_value_error(exc):
    if isinstance(exc, xdr.XdrError):
        return True
    cause = getattr(exc, "__cause__", None)
    if cause is not None:
        return isinstance(cause, xdr.XdrError)
    return (type(exc).__name__ == "Fail" and
            getattr(exc, "kind", None) in ("static_check_failed", "setup_failed"))


def check_declared_variants(T, R, harness, seed, compiler):
    bad = []
    controls = CONTROL.controls_of(harness)
    if not controls:
        return bad
    for oi, oracle in enumerate(harness.get("oracle") or []):
        if oracle not in controls:
            continue
        control = oracle.get("control") or {}
        try:
            step = int(control.get("step", oracle.get("step") or 0))
        except (TypeError, ValueError):
            bad.append(f"oracle[{oi}].control.step: an integer step is needed")
            continue
        steps = seed.get("steps") or []
        args = ((steps[step].get("args") or {})
                if 0 <= step < len(steps) else {})
        for path, value in CONTROL.ctl_map(control, "args", "path").items():
            current = args.get(path)
            if isinstance(current, (list, dict)) and isinstance(value, str):
                bad.append(
                    f"oracle[{oi}].control.args.{path}: a {type(current).__name__} value is needed "
                    f"(got a JSON string); write the control in its actual request shape")
        slots = seed.get("slots") or {}
        for name, value in CONTROL.ctl_map(control, "slots", "name").items():
            current = slots.get(name)
            if isinstance(current, (list, dict)) and isinstance(value, str):
                bad.append(
                    f"oracle[{oi}].control.slots.{name}: a {type(current).__name__} value is needed "
                    f"(got a JSON string); write the control in its actual request shape")
    if bad:
        return bad
    control_seed, _ = CONTROL.control_seed(harness, seed)
    control_harness, _ = CONTROL.control_harness(harness)
    try:
        compiler(control_harness or harness, control_seed, T, R)
    except Exception as exc:
        if not compile_value_error(exc):
            raise
        bad.append(f"oracle control request compile failed: {type(exc).__name__}: {exc}")
    return bad


def check_roles(T, R):
    bad, known = [], set(R["_roles"])
    for key, m in R["procs"].items():
        if ":" not in key:
            bad.append(f"{key}: it is not in the form 'prog:PROC'")
            continue
        prog, proc = key.split(":", 1)
        try:
            paths = T.arg_paths(prog, proc)
        except xdr.XdrError as e:
            bad.append(f"{key}: {e}")
            continue
        for p, role in m.items():
            if p not in paths:
                bad.append(f"{key}: the path {p!r} is not in the table (the ones there are {sorted(paths)})")
            if role not in known:
                bad.append(f"{key}.{p}: unknown role {role!r} (the ones it knows are {sorted(known)})")
        for p in paths:
            if p not in m:
                bad.append(f"{key}: the path {p!r} has no role - "
                           f"a field with no role is not assumed to be a value")
    for sect in ("clears_host_state", "teardown_ok"):
        for key in (R.get(sect) or {}).get("procs") or []:
            if key not in R["procs"]:
                bad.append(f"{sect}: {key} is not in procs")
    return bad


def check_op_roles(T, R):
    bad, known = [], set(R["_roles"])
    for op, m in (R.get("ops") or {}).items():
        if op not in T.ops:
            bad.append(f"ops {op}: an op that is not in nfs4_ops.json")
            continue
        try:
            _arm, at = T.op_arg_type(op)
        except Exception as e:
            bad.append(f"ops {op}: {e}")
            continue
        paths = {lf["path"] for lf in T.op_leaves(at)}
        for pth, role in m.items():
            if pth not in paths:
                bad.append(f"ops {op}: the path {pth!r} is not in the table")
            if role not in known:
                bad.append(f"ops {op}.{pth}: unknown role {role!r}")
        for pth in paths:
            if pth not in m:
                bad.append(f"ops {op}: the path {pth!r} has no role")
    return bad


def role_of(R, prog, proc, path, T=None):
    m = None
    if T is not None:
        try:
            m = R["_canon"].get(f"{prog}:{T.canon_proc(prog, proc)}")
        except xdr.XdrError:
            m = None
    if m is None:
        m = R["_canon"].get(f"{prog}:{proc}") or R["procs"].get(f"{prog}:{proc}")
    if m is None:
        raise Bad(f"the roles of {prog}:{proc} are not laid out - they have to go into xdr/field_roles.json")
    if path not in m:
        raise Bad(f"the {path!r} of {prog}:{proc} has no role")
    return m[path]


NFS40_MAX_OP = 39


def nfs4_minor(prog):
    if prog.startswith("nfs4."):
        tail = prog.split(".", 1)[1]
        if tail.isdigit():
            return int(tail)
    return 0


def argop_arms(T):
    _k, u = T.resolve("nfs_argop4")
    arms = {}
    for c in u.get("cases") or []:
        a = c.get("arm")
        if a:
            for v in c.get("values") or []:
                arms[v] = (a.get("name"), a.get("type"))
    return arms


def op_specs(T, ops, args):
    out = {}
    for j, o in enumerate(ops or []):
        op = (o or {}).get("op")
        try:
            _arm, at = T.op_arg_type(op)
        except xdr.XdrError:
            continue
        if not at:
            continue

        def sel(dpath, _j=j):
            return (args or {}).get(f"ops[{_j}].{dpath}")

        for lf in T.op_leaves(at, sel=sel):
            pth = lf.get("path") or ""
            out[f"ops[{j}].{pth}" if pth else f"ops[{j}]"] = lf
    return out


def op_seed_paths(T, R, ops, args):
    out = {}
    for key, lf in op_specs(T, ops, args).items():
        j = int(key.split("]", 1)[0][len("ops["):])
        op = ((ops or [])[j] or {}).get("op")
        pth = key.split("].", 1)[1] if "]." in key else ""
        try:
            role = role_of_op(R, op, pth)
        except Bad:
            continue
        if role in HARNESS_FILLS:
            continue
        out[key] = (lf, role)
    return out


PREDICT = re.compile(r"^predict:(?:[+-]\d+|[0-9a-fA-F]{2,})$")


def is_predict(v):
    return isinstance(v, str) and bool(PREDICT.match(v.strip()))


def check_compound(T, R, h, s2, w, prog, proc):
    bad = []
    if proc != "COMPOUND":
        return [f"{w}: `ops` goes only on a COMPOUND step (proc={proc!r})"]
    minor = nfs4_minor(prog)
    ops = h.get("ops") or []
    if not ops:
        bad.append(f"{w}: `ops` is empty - the COMPOUND has no op")
    arms = argop_arms(T)
    args = s2.get("args") or {}
    need, known = set(), set()
    seen_fh = False
    seen_seq = False
    for j, o in enumerate(ops):
        op = o.get("op")
        if "opnum" in o:
            try:
                raw_opnum = o["opnum"]
                if isinstance(raw_opnum, bool) or not isinstance(raw_opnum, (int, str)):
                    raise ValueError("opnum is not an integer")
                opnum = int(raw_opnum, 0) if isinstance(raw_opnum, str) else raw_opnum
                bytes.fromhex(str(o.get("body_hex") or ""))
                if not 0 <= opnum <= 0xffffffff:
                    raise ValueError("opnum is outside uint32")
            except (TypeError, ValueError) as exc:
                bad.append(f"{w}.ops[{j}]: invalid raw operation ({exc})")
            continue
        if op not in arms:
            bad.append(f"{w}.ops[{j}]: the op {op!r} is not in the table")
            continue
        meta = T.ops.get(op) or {}
        if not meta.get("supported", True):
            bad.append(f"{w}.ops[{j}]: {op} is not supported by this kernel")
        if minor == 0 and int(meta.get("number") or 0) > NFS40_MAX_OP:
            bad.append(f"{w}.ops[{j}]: {op} is an NFSv4.1 op (number "
                       f"{meta.get('number')}) - with minorversion 0 the server "
                       f"returns OP_ILLEGAL (measured)")
        if op == "OP_SEQUENCE":
            seen_seq = True
        elif minor >= 1 and not seen_seq and not T.op_first_allowed(op):
            bad.append(f"{w}.ops[{j}]: {op} can only be sent inside a session - either "
                       f"make the first op of this COMPOUND an OP_SEQUENCE (making the session "
                       f"first) or use only an op allowed outside a session, like "
                       f"EXCHANGE_ID or CREATE_SESSION (measured: NFS4ERR_OP_NOT_IN_SESSION)")
        if op in ("OP_PUTFH", "OP_PUTROOTFH", "OP_PUTPUBFH", "OP_RESTOREFH"):
            seen_fh = True
        elif T.op_needs_fh(op) and not seen_fh:
            bad.append(f"{w}.ops[{j}]: {op} needs a current handle but there is no "
                       f"OP_PUTFH (or PUTROOTFH) in front - the server "
                       f"returns NFS4ERR_NOFILEHANDLE")
        _arm, at = arms[op]

        def _sel(dpath, _j=j):
            return args.get(f"ops[{_j}].{dpath}")

        leaves = T.op_leaves(at, sel=_sel) if at else []
        for lf in leaves:
            p = lf.get("path") or ""
            key = f"ops[{j}].{p}" if p else f"ops[{j}]"
            known.add(key)
            try:
                r = role_of_op(R, op, p)
            except Bad as e:
                bad.append(f"{w}.ops[{j}]: {e}")
                continue
            if r in SEED_FILLS:
                need.add(key)
            elif (r in HARNESS_FILLS and key in args
                  and not is_predict(args.get(key))):
                bad.append(f"{w}.{key}: the role is {r} - the harness fills it. "
                           f"It does not go in the seed")
        exp = o.get("expect")
        if exp:
            try:
                dom = T.result_status(prog, proc)
            except xdr.XdrError:
                dom = None
            if dom and exp not in dom:
                bad.append(f"{w}.ops[{j}]: expect {exp!r} is not an NFSv4 status")
    known |= {"tag", "minorversion"}
    if "minorversion" in args and args["minorversion"] != nfs4_minor(prog):
        bad.append(f"{w}: minorversion {args['minorversion']!r} disagrees with prog {prog} "
                   f"(the runner follows prog)")
    miss = sorted(need - set(args))
    extra = sorted(set(args) - known)
    if miss:
        bad.append(f"{w} {prog} COMPOUND: an op field the seed has to fill is missing {miss}")
    if extra:
        bad.append(f"{w} {prog} COMPOUND: a field that is not in the op table {extra}")
    return bad


def role_of_op(R, op, path):
    m = (R.get("ops") or {}).get(op)
    if m is None:
        raise Bad(f"the roles of {op} are not laid out - they have to go into the "
                  f"`ops` of xdr/field_roles.json")
    if path not in m:
        raise Bad(f"the {path!r} of {op} has no role")
    return m[path]


def check(T, R, harness, seed, warn_out=None, compile_requests=None):
    bad = []
    warn = warn_out if warn_out is not None else []
    note = []
    hc, sc = harness.get("cand_id"), seed.get("cand_id")
    if hc != sc:
        bad.append(f"cand_id mismatch: the harness has {hc!r} and the seed {sc!r}")

    names = {i["name"] for i in harness.get("identity") or []}
    if not names:
        bad.append("there is no identity declaration - there is no telling which identity it is sent from")
    slots = set(harness.get("slots") or [])
    bound = set((seed.get("slots") or {}))
    if slots - bound:
        bad.append(f"slots that are not bound {sorted(slots - bound)}")
    if bound - slots:
        bad.append(f"slots the harness did not declare {sorted(bound - slots)}")

    seen_slots = set()
    for blk in ("steps", "teardown", "contend"):
        hsteps = harness.get(blk) or []
        ssteps = seed.get(blk) or []
        if not hsteps and not ssteps:
            continue
        if len(hsteps) != len(ssteps):
            bad.append(f"{blk} step count mismatch: the harness has {len(hsteps)} and the seed {len(ssteps)}")
            continue
        for i, (h, s2) in enumerate(zip(hsteps, ssteps)):
            w = f"{blk}[{i}]"
            prog, proc = h.get("prog"), h.get("proc")
            if (h.get("action") or "").strip() == "wait":
                continue
            if not h.get("as"):
                bad.append(f"{w}: `as` is missing")
            elif h["as"] not in names:
                bad.append(f"{w}: the identity {h['as']!r} was not declared "
                           f"(identity {sorted(names)})")
            if not h.get("conn") and h.get("action") != "wait":
                bad.append(f"{w}: `conn` is missing")
            if h.get("action"):
                if h["action"] not in CONN_ACTIONS:
                    bad.append(f"{w}: unknown connection action {h['action']!r} "
                               f"(the ones it knows are {list(CONN_ACTIONS)})")
                if h.get("proc") or h.get("ops"):
                    bad.append(f"{w}: a connection-action step carries no proc or ops")
                if h.get("expect_reply"):
                    bad.append(f"{w}: a connection action returns no status - "
                               f"it carries no expect_reply")
                if (s2.get("args") or {}):
                    bad.append(f"{w}: a connection-action step has no seed field "
                               f"{sorted(s2.get('args') or {})}")
                if h["action"] in ("open", "reconnect") and h.get("prog") and \
                        h["prog"] not in xdr.PROG_ALIAS:
                    bad.append(f"{w}: the prog {h['prog']!r} of the connection action is unknown")
                continue
            if h.get("auth") not in (None, "") :
                if h["auth"] not in AUTH_KINDS:
                    bad.append(f"{w}: unknown credential kind {h['auth']!r} "
                               f"(the ones it knows are {[x for x in AUTH_KINDS if x]})")
                if h["auth"] in ("tls", "gss_init") and \
                        str(h.get("proc") or "").upper().endswith("NULL") is False:
                    bad.append(f"{w}: the credential {h['auth']} attaches only to the NULL procedure "
                               f"(got {h.get('proc')!r})")
                if h.get("gss_token"):
                    try:
                        bytes.fromhex(h["gss_token"])
                    except ValueError:
                        bad.append(f"{w}: gss_token is not hex")
            if blk == "steps":
                dom = None
                try:
                    dom = T.result_status(prog, proc)
                except xdr.XdrError:
                    dom = None
                exp = h.get("expect_reply")
                if dom:
                    if exp is None:
                        bad.append(f"{w}: `expect_reply` is missing - there is no telling what to compare with "
                                   f"(possible: {sorted(dom)[:6]}...)")
                    elif exp not in dom and not str(exp).startswith("RPC_"):
                        bad.append(f"{w}: expect_reply {exp!r} is not a result status of "
                                   f"{prog} {proc} (possible: {sorted(dom)})")
                elif exp not in (None, ""):
                    if not str(exp).startswith("RPC_"):
                        bad.append(f"{w}: {prog} {proc} returns no result status - "
                                   f"expect_reply {exp!r} must name an RPC_* reply or be empty")
            if h.get("ops") is not None:
                bad += check_compound(T, R, h, s2, w, prog, proc)
                continue
            try:
                paths = T.arg_paths(prog, proc, s2.get("args") or {})
            except xdr.XdrError as e:
                bad.append(f"{w}: {e}")
                continue
            args = s2.get("args") or {}
            need = set()
            for p2 in paths:
                try:
                    r = role_of(R, prog, proc, p2, T)
                except Bad as e:
                    bad.append(f"{w}: {e}")
                    continue
                if r in SEED_FILLS:
                    need.add(p2)
            miss = sorted(need - set(args))
            extra = sorted(set(args) - set(paths))
            if miss:
                bad.append(f"{w} {prog} {proc}: a field the seed has to fill is missing {miss}")
            if extra:
                bad.append(f"{w} {prog} {proc}: a field that is not in the table {extra}")
            for p2, v in args.items():
                if p2 not in paths:
                    continue
                try:
                    r = role_of(R, prog, proc, p2, T)
                except Bad:
                    continue
                if r in HARNESS_FILLS and not is_predict(
                        (s2.get("args") or {}).get(p2)):
                    bad.append(f"{w}.{p2}: the role is {r} - the harness fills it. "
                               f"It does not go in the seed")
                    continue
                if r == "identity_slot":
                    if not (isinstance(v, str) and v.startswith("$")):
                        bad.append(f"{w}.{p2}: an identity slot has to be '$name' "
                                   f"(got {v!r})")
                    elif v[1:] not in slots:
                        bad.append(f"{w}.{p2}: the slot {v!r} was not declared "
                                   f"(slots {sorted(slots)})")
                    else:
                        seen_slots.add((blk, v))
                    continue
                dom = paths[p2].get("domain")
                if dom and isinstance(v, str) and v not in dom:
                    bad.append(f"{w}.{p2}: {v!r} is not valid "
                               f"(possible: {sorted(dom)})")

    in_steps = {v for b, v in seen_slots if b == "steps"}
    in_td = {v for b, v in seen_slots if b == "teardown"}
    clears = set()
    wipe = set()
    for key in (R.get("clears_host_state") or {}).get("procs") or []:
        try:
            wipe.add(canon(T, key))
        except (xdr.XdrError, ValueError):
            wipe.add(key)
    for st in harness.get("teardown") or []:
        try:
            k = canon(T, f"{st.get('prog')}:{st.get('proc')}")
        except (xdr.XdrError, ValueError):
            continue
        if k in wipe:
            clears.add(st.get("as"))
    nst = len(harness.get("steps") or [])
    covered = {}
    _used_as = {s.get("as") for s in (harness.get("steps") or [])}
    _used_as |= {s.get("as") for s in (harness.get("contend") or [])}
    _used_as |= {s.get("as") for s in (harness.get("teardown") or [])}
    _unused = [i for i in (harness.get("identity") or [])
               if i.get("name") and i["name"] not in _used_as]
    if not any((i or {}).get("src") == "in_export"
               for i in (harness.get("identity") or [])
               if i.get("name") in _used_as):
        _fh = next((i for i in _unused if (i or {}).get("src") == "in_export"),
                   None)
        if _fh is not None:
            _unused = [i for i in _unused if i is not _fh]
    if _unused:
        harness["identity"] = [i for i in harness["identity"] if i not in _unused]
        note.append("removed an identity declaration that is not used "
                    + str([i.get("name") for i in _unused])
                    + " - not one step used that name. If a two-actor scenario was "
                      "intended, this harness does not express it")
    _txt = json.dumps(seed, ensure_ascii=False) + json.dumps(harness, ensure_ascii=False)
    for _sl in (seed.get("slots") or {}):
        if f"${_sl}" not in _txt:
            bad.append(f"slots[{_sl!r}] was declared but no field refers to `${_sl}` "
                       f"- a slot that is not used is not declared")
    for b, rb in enumerate(harness.get("repeat_blocks") or []):
        w = f"repeat_blocks[{b}]"
        try:
            fr, to, tm = int(rb.get("from")), int(rb.get("to")), int(rb.get("times"))
        except (TypeError, ValueError):
            bad.append(f"{w}: from, to and times have to be integers ({rb})")
            continue
        if not (0 <= fr <= to < nst):
            bad.append(f"{w}: the range is outside steps [{fr}..{to}] ({nst} steps)")
            continue
        if tm < 2:
            bad.append(f"{w}: times={tm} - at one time there is no reason for a block")
        elif tm > 256:
            bad.append(f"{w}: times={tm} is over the limit of 256 - one candidate would take "
                       f"the round's budget")
        if not (rb.get("why") or "").strip():
            bad.append(f"{w}: why is empty - **why** this range **is one block** has to be written")
        for k in range(fr, to + 1):
            if k in covered:
                bad.append(f"{w}: steps[{k}] overlaps repeat_blocks[{covered[k]}] - "
                           f"one step goes into one block only")
            covered[k] = b
            r_ = int((harness["steps"][k].get("repeat") or 1))
            if (harness["steps"][k].get("action") or "").strip() == "wait":
                continue
            if r_ > 1:
                bad.append(f"{w}: steps[{k}] has repeat={r_} - a step inside a block "
                           f"carries no repeat (the block repeats it). It would be counted twice")
    for g in {h.get("overlap") for h in (harness.get("steps") or []) if h.get("overlap")}:
        idxs = [i for i, h in enumerate(harness.get("steps") or [])
                if h.get("overlap") == g]
        if len({covered.get(i) for i in idxs}) > 1:
            bad.append(f"overlap {g!r}: its members {idxs} are in different repeat blocks "
                       f"(or only some are inside a block) - a group has to be inside one "
                       f"block to be sent in step")

    hsteps_ = harness.get("steps") or []
    cont = harness.get("contend") or []
    at_of = {}
    for j, c in enumerate(cont):
        w = f"contend[{j}]"
        try:
            at = int(c.get("at"))
        except (TypeError, ValueError):
            bad.append(f"{w}: `at` is not a step number ({c.get('at')!r}) - "
                       f"it has to point at which step to overlap")
            continue
        if not (0 <= at < len(hsteps_)):
            bad.append(f"{w}: `at`={at} is outside the steps range ({len(hsteps_)} steps)")
            continue
        at_of.setdefault(at, []).append((j, c))
        if c.get("conn") and c["conn"] == hsteps_[at].get("conn"):
            bad.append(f"{w}: it uses **the same connection** as steps[{at}] "
                       f"{c['conn']!r} - requests on one connection are ordered, so they "
                       f"do not overlap")
        cr = int(c.get("repeat") or 1)
        sr = int(hsteps_[at].get("repeat") or 1)
        if cr != sr:
            bad.append(f"{w}: repeat differs from steps[{at}] ({cr} vs {sr}) - "
                       f"to be sent in step they have to match")

    groups = {}
    for i, h in enumerate(harness.get("steps") or []):
        g = h.get("overlap")
        if g:
            groups.setdefault(g, []).append((i, h))
    for g, members in groups.items():
        if len(members) < 2:
            note.append(f"overlap {g!r}: it has {len(members)} members - with nothing to overlap "
                        f"it is sent **one after another**. If a race was to be measured, this harness "
                        f"does not measure it (if a contend points at this step, it overlaps with that)")
            continue
        _limit = concurrency.overlap_limit(
            g, members, at_of, hsteps_, _lab_lockd_threads())
        if _limit and _limit.get("note"):
            note.append(_limit["note"])
        elif _limit:
            warn.append(_limit["why"])
        idxs = sorted(i for i, _h in members)
        if idxs != list(range(idxs[0], idxs[0] + len(idxs))):
            bad.append(
                f"overlap {g!r}: its members are not adjacent {idxs} - the runner sends only "
                f"consecutive steps as one group. With another step in between they do not overlap and "
                f"go one after another")
        conns = [h.get("conn") for _i, h in members]
        if len(set(conns)) != len(conns):
            bad.append(f"overlap {g!r}: it uses the same connection {conns} - "
                       f"requests on one connection are ordered, so they do not overlap")
        reps = {int(h.get("repeat") or 1) for _i, h in members}
        if len(reps) != 1:
            bad.append(f"overlap {g!r}: the repeats differ {sorted(reps)} - "
                       f"inside a group they have to match to be sent in step")
    td_ok = set()
    for key in (R.get("teardown_ok") or {}).get("procs") or []:
        try:
            td_ok.add(canon(T, key))
        except (xdr.XdrError, ValueError):
            td_ok.add(key)
    for i, h in enumerate(harness.get("teardown") or []):
        if h.get("overlap"):
            bad.append(f"teardown[{i}]: it cannot carry an overlap - cleanup is ordered")
        key = f"{h.get('prog')}:{h.get('proc')}"
        try:
            k = canon(T, key)
        except (xdr.XdrError, ValueError):
            k = key
        td_ops = set((R.get("teardown_ok") or {}).get("ops") or [])
        if h.get("ops") and td_ops & {o.get("op") for o in h["ops"]}:
            continue
        if td_ok and k not in td_ok:
            bad.append(f"teardown[{i}]: {key} is not a procedure that clears state - "
                       f"put in teardown, no cleanup happens "
                       f"(the ones that can be used: {sorted(td_ok)})")

    for blk in ("steps", "teardown", "contend"):
        for i, (h, s2) in enumerate(zip(harness.get(blk) or [], seed.get(blk) or [])):
            prog, proc = h.get("prog"), h.get("proc")
            try:
                paths = T.arg_paths(prog, proc)
            except Exception:
                continue
            for p_, v_ in ((s2 or {}).get("args") or {}).items():
                if p_ == "tag":
                    continue
                sp_ = paths.get(p_)
                if not sp_ or sp_.get("kind") not in ("varopaque", "fixopaque"):
                    continue
                if not isinstance(v_, str) or v_.startswith("$"):
                    continue
                try:
                    bytes.fromhex(v_)
                except ValueError:
                    bad.append(f"{blk}[{i}].{p_}: {hex_why(v_)}. "
                               f"it is the same rule as a slot and an exact seed")

    for blk in ("steps", "teardown", "contend"):
        for i, (h, s2) in enumerate(zip(harness.get(blk) or [], seed.get(blk) or [])):
            args = (s2 or {}).get("args") or {}
            if "count" not in args or "data" not in args:
                continue
            dv = args["data"]
            try:
                nbytes = (len(bytes.fromhex(dv)) if isinstance(dv, str)
                          else len(dv or b""))
            except ValueError:
                bad.append(f"{blk}[{i}] {h.get('prog')}:{h.get('proc')}: "
                           f"data is not hex ({dv!r}) - a byte field is written in "
                           f"hex (4 bytes = \"41414141\")")
                continue
            except Exception:
                continue
            try:
                cv = int(args["count"])
            except (TypeError, ValueError):
                continue
            if cv != nbytes:
                bad.append(
                    f"{blk}[{i}] {h.get('prog')}:{h.get('proc')}: count={cv} but "
                    f"data is {nbytes} bytes ({dv!r}) - the kernel refuses it with "
                    f"GARBAGE_ARGS. The two values have to match")

    for at, items in sorted(at_of.items()):
        ps = sorted({(c.get("prog") or "") for _j, c in items})
        kinds = "nfsd" if any(not p.startswith("nlm") for p in ps) else "nlm"
        note.append(f"{len(items)} contending steps overlap steps[{at}] {ps} "
                    f"-> race contexts {kinds}")
    if warn_out is not None and note:
        warn_out.extend("note: " + x for x in note)

    progs = {h.get("prog") for h in (harness.get("steps") or [])}
    fh = (harness.get("needs") or {}).get("fh")
    if (progs & {"nlm1", "nlm3"}) and fh != "nfs2_form":
        bad.append(f"fh={fh!r} but steps use {sorted(progs & {'nlm1', 'nlm3'})} "
                   f"- the handle field of NLM v1/v3 is a fixed 32 bytes (NLM_FHSIZE) and "
                   f"cannot hold NFSv3's 36-byte handle. It has to be nfs2_form")
    gate = harness.get("gate")
    if gate in ("G1", "G2"):
        outside = {i["name"] for i in (harness.get("identity") or [])
                   if i.get("src") == "out_of_export"}
        drove = [(i, st.get("as"))
                 for i, st in enumerate(harness.get("steps") or [])
                 if st.get("as") in outside]
        if drove:
            bad.append(
                f"the gate is {gate} but steps{[i for i, _ in drove]} are sent from the "
                f"out-of-export identities {sorted({a for _, a in drove})} - those "
                f"sources are refused at the client mapping (denied:auth) and do not reach the "
                f"service code. An out-of-export identity is for G0 (bypass) candidates "
                f"only. To make the attacker another host, vary caller_name from the same "
                f"in-export address")
    for i, h in enumerate(harness.get("steps") or []):
        r = h.get("repeat")
        if r is not None and (not isinstance(r, int) or r < 1):
            bad.append(f"steps[{i}]: repeat is not an integer of 1 or more ({r!r})")

    hostkey = {i["name"]: (i.get("caller_name"), i.get("src"))
               for i in (harness.get("identity") or [])}
    step_as = {hostkey.get(st.get("as")) for st in (harness.get("steps") or [])}
    clears = {hostkey.get(a) for a in clears}
    if harness.get("teardown"):
        if not (step_as and step_as <= clears):
            lost = sorted(in_steps - in_td)
            if lost:
                bad.append(f"slots teardown does not clear up {lost} - the next candidate gets contaminated")
    elif in_steps:
        bad.append("there is no teardown - the state left behind contaminates the next candidate")
    if not bad:
        compiler = compile_requests or request_compiler()
        try:
            compiler(harness, seed, T, R)
        except Exception as exc:
            if not compile_value_error(exc):
                raise
            bad.append(f"request compile failed: {type(exc).__name__}: {exc}")
    if not bad:
        bad.extend(check_declared_variants(T, R, harness, seed, compiler))
    return bad


def main(argv):
    if len(argv) < 2 or argv[1] not in ("roles", "check"):
        sys.exit("usage: seed.py roles | seed.py check HARNESS.json SEED.json")
    T, R = load()
    if argv[1] == "roles":
        bad = check_roles(T, R)
        print(f"  the role table - {len(R['procs'])} procedures")
        for key in sorted(R["procs"]):
            prog, proc = key.split(":", 1)
            try:
                n = len(T.arg_paths(prog, proc))
            except xdr.XdrError:
                n = "?"
            print(f"    {key:22s} paths {n}")
        if bad:
            print(f"  {len(bad)} failed")
            for b in bad:
                print(f"    {b}")
            return 1
        print("  passed. Every path has a role and every role path is in the table")
        return 0
    if len(argv) < 4:
        sys.exit("usage: seed.py check HARNESS.json SEED.json")
    harness = json.loads(pathlib.Path(argv[2]).read_text())
    seed = json.loads(pathlib.Path(argv[3]).read_text())
    bad = check(T, R, harness, seed)
    print(f"  seed check - {harness.get('cand_id')} "
          f"steps {len(harness.get('steps') or [])}")
    if bad:
        print(f"  {len(bad)} failed")
        for b in bad:
            print(f"    {b}")
        return 1
    print("  passed. 0 checks failed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

AUTH_WORDS = (
    (r"AUTH_?TLS|RPC_AUTH_TLS|xprtsec|STARTTLS", "tls"),
    (r"RPCSEC_?GSS|RPC_GSS_PROC_INIT|GSS_?INIT|gss", "gss_init"),
    (r"AUTH_?NULL|without credentials|no credential", "null"),
)
CONN_WORDS = (
    (r"TCP_?RST|\bRST\b|reset the connection|abortive", "reset"),
    (r"TCP_?FIN|\bFIN\b|closes? the connection|connection close", "close"),
    (r"RECONNECT|re-?connects?", "reconnect"),
    (r"TCP_?CONNECT|opens? a (?:new )?connection", "open"),
)
REPLY_WORDS = re.compile(r"\s*(?:transport\s+)?repl(?:y|ies)\s*$", re.I)
OP_IN_PROC = re.compile(r"\bOP_[A-Z0-9_]+")


def proc_hint(key):
    prog, _, raw = (key or "").partition(":")
    txt = (raw or "").strip()
    out = {"prog": prog, "proc": None, "auth": None, "action": None,
           "ops": [], "why": ""}
    if not txt or txt in ("None", "none", "?"):
        out["why"] = ("the record did not name a procedure - if the premise is an event of the "
                      "transport layer, write it as a connection-action step (open · close · reset · reconnect · wait), "
                      "and otherwise pick and write which RPC drives it")
        return out
    for pat, kind in AUTH_WORDS:
        if re.search(pat, txt, re.I):
            out["auth"] = kind
            break
    for pat, act in CONN_WORDS:
        if re.search(pat, txt, re.I):
            out["action"] = act
            break
    cb = re.findall(r"\bCB_[A-Z][A-Z0-9_]*", txt)
    cb = [c for c in cb if c not in ("CB_NULL", "CB_COMPOUND")]
    if cb and not OP_IN_PROC.search(txt):
        out["proc"] = "CB_COMPOUND"
        out["ops"] = ["OP_" + c for c in cb]
        out["why"] = ("it is received as a `CB_COMPOUND` step - " + ", ".join(out["ops"])
                      + " are ops inside it (a callback program has only two procedures, "
                      "CB_NULL and CB_COMPOUND). Listen with `action: \"listen\"` + "
                      "`await_callback` and answer with `cb_reply`")
        return out
    ops = OP_IN_PROC.findall(txt)
    if ops:
        out["ops"] = ops
        out["proc"] = "COMPOUND"
    else:
        t = REPLY_WORDS.sub("", txt)
        t = re.sub(r"\(([^)]*)\)", " ", t)
        t = re.sub(r"[/,]", " ", t)
        for pat, _k in AUTH_WORDS + CONN_WORDS:
            t = re.sub(pat, " ", t, flags=re.I)
        names = [w for w in re.split(r"\s+", t.strip()) if re.match(r"^[A-Za-z][A-Za-z0-9_]*$", w)]
        if names:
            out["proc"] = names[0]
    bits = []
    if out["auth"]:
        bits.append(f"sent with the credential `auth: \"{out['auth']}\"`")
    if out["action"]:
        bits.append(f"it is a connection-action step, `action: \"{out['action']}\"` (not an RPC)")
    if out["ops"]:
        bits.append(f"the ops of the COMPOUND step {out['ops']}")
    if REPLY_WORDS.search(txt) and not out["action"]:
        bits.append("it is a step that **answers** what the server sent - for NLM we send a "
                    "`*_RES` (there is a role row), and an NFSv4 callback is listened for with `listen` and "
                    "`await_callback`")
    out["why"] = " · ".join(bits)
    return out
