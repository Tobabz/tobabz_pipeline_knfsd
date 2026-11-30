#!/usr/bin/env python3
import json
import os
import pathlib
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lab as LABJSON
import seed as S
import off_profile as OFFPROF
import inject_oracle as INJECTO
import probe_oracle as PROBEO
import xdr

HERE = pathlib.Path(__file__).resolve().parent
S2 = HERE.parent

LAB = LABJSON.flat()


CALLBACK_PROGS = set()
CB_ALIAS = {"nlm-cb1": "nlm1", "nlm-cb3": "nlm3", "nlm-cb4": "nlm4"}

ALLOC_PRECOND = re.compile(
    r"allocation fails|allocation failure|fails to allocate|credential "
    r"allocation|rpc_create|memory pressure|under memory|\bENOMEM\b", re.I)

CB_REPLY_PROC = re.compile(r"repl(?:y|ies)|\bRES\b|_RES|callback", re.I)

SKIP_WHY = {
    "no_transport": "it is a callback program - the server calls the client, so "
                    "the harness has to be the listening side. run_harness.py has no listener",
    "no_program_alias": "there is no wire format table - that program is not in "
                        "the PROG_ALIAS of bin/xdr.py",
    "not_in_table": "that procedure is not in the table of that version",
    "prog_not_named": "the record **did not name an RPC program** (`None`). It is not a problem "
                      "with the table - if the premise is an event of the transport layer, write it as a "
                      "connection-action step, and otherwise the generator has to pick which RPC drives it",
    "proc_not_in_version": "that procedure is **not dispatched by this version** - the name "
                           "is in the table but the kernel's version struct cuts it off (NLM v1 has "
                           "vs_nproc=17, fs/lockd/svcproc.c). Writing it with another version "
                           "works",
    "proc_not_named": "the record **did not name a procedure**. The program is known but which "
                      "call it is is missing - the generator picks (the prompt says so)",
    "no_role_row": "xdr/field_roles.json has no role row for that procedure",
    "needs_session": "it is a COMPOUND of NFSv4.1+ - the session comes first. **Measured**: "
                     "sending PUTROOTFH+GETFH with minorversion 1 has the server return "
                     "NFS4ERR_OP_NOT_IN_SESSION. The "
                     "EXCHANGE_ID+CREATE_SESSION+SEQUENCE machinery (slot management included) has "
                     "to come in. If the same hypothesis can be written for v4.0, that one "
                     "runs today",
    "op_is_v41_only": "the op came in with NFSv4.1 (op number > 39) and sending it with "
                      "minorversion 0 has the server return OP_ILLEGAL (measured: "
                      "OP_RECLAIM_COMPLETE(58)). The session machinery has to come in",
    "op_has_union": "the arguments of that op have a union field, so the roles cannot be written - "
                    "the discriminator and the arm have to be taken together (`blocked` in field_roles)",
    "no_op_role_row": "the `ops` of xdr/field_roles.json has no role row for that op",
    "op_not_in_argop4": "the `nfs_argop4` of the wire format table has no arm for that op - the "
                        "table comes from the `.x` of RFC 5661 (4.1), so a **4.2-only op** "
                        "(COPY · CLONE · SEEK · OFFLOAD_*) is caught here. To use that op, "
                        "its definition has to be added to the table",
    "needs_response_binding": "the arguments of that op hold **a value the server returns** (clientid · "
                              "stateid · sessionid · seqid). There is as yet no way to take a value "
                              "out of one step's response and bind it into a later step - "
                              "writing a literal now has the server refuse it "
                              "(measured: sending clientid=0 in an OP_LOCKT "
                              "gives NFS4ERR_STALE_CLIENTID). When response binding comes in, "
                              "OP_LOCKT · OP_LOCKU · OP_READ · OP_WRITE are "
                              "unlocked together",
    "op_unsupported_by_kernel": "this kernel does not support that op "
                                "(supported=false in nfs4_ops.json)",
}

NFS40_MAX_OP = 39


def proc_alts(T, prog, proc):
    tail = str(proc or "").strip().upper().replace(" ", "_")
    tail = tail.rsplit("_", 1)[-1] if "_" in tail else tail
    if not tail:
        return []
    fam = str(prog or "")[:3].lower()
    out = []
    for pg in sorted(xdr.PROG_ALIAS):
        if not str(pg).lower().startswith(fam) or pg == prog:
            continue
        for pc in T.procs(pg):
            if str(pc).upper().endswith(tail):
                out.append((pg, pc))
    return out


def nfs4_minor(prog):
    if prog.startswith("nfs4."):
        tail = prog.split(".", 1)[1]
        if tail.isdigit():
            return int(tail)
    return 0


def compound_why(T, R, prog, op):
    meta = T.ops.get(op) or {}
    if not meta:
        return "not_in_table"
    if not meta.get("supported", True):
        return "op_unsupported_by_kernel"
    try:
        T.op_arg_type(op)
    except xdr.XdrError:
        return "op_not_in_argop4"
    if (R.get("ops") or {}).get(op) is None:
        return "no_op_role_row"
    if nfs4_minor(prog) == 0 and int(meta.get("number") or 0) > NFS40_MAX_OP:
        return "op_is_v41_only"
    return None


CONTEND_OK = ("nfs3:NFSPROC3_WRITE", "nfs3:NFSPROC3_READ", "nfs3:NFSPROC3_COMMIT",
              "nfs3:NFSPROC3_GETATTR", "nfs3:NFSPROC3_ACCESS",
              "nfs3:NFSPROC3_READDIR", "nfs3:NFSPROC3_LOOKUP",
              "nfs3:NFSPROC3_LINK")


def contend_procs(T, R):
    out = []
    for key in CONTEND_OK:
        try:
            c = S.canon(T, key)
        except Exception:
            continue
        if c in R["_canon"]:
            out.append(key)
    return out


def contend_used(T, R):
    return [S.canon(T, k) for k in contend_procs(T, R)]


def classify(T, R, key):
    prog = key.split(":", 1)[0]
    if prog in CB_ALIAS:
        key = f"{CB_ALIAS[prog]}:{key.split(':', 1)[1]}"
        prog = CB_ALIAS[prog]
    if prog in CALLBACK_PROGS:
        return "no_transport"
    if prog not in xdr.PROG_ALIAS:
        if prog in ("", "None", "none", "?"):
            return "prog_not_named"
        return "no_program_alias"
    try:
        c = S.canon(T, key)
        if c.split(":", 1)[1] not in T.procs(prog):
            return "proc_not_in_version"
    except (xdr.XdrError, ValueError):
        proc = key.split(":", 1)[1]
        if prog.startswith("nfs4") and T.ops.get(proc) is not None:
            return compound_why(T, R, prog, proc)
        h = S.proc_hint(key)
        if h["action"]:
            return None
        if h["ops"]:
            if all(o.startswith("OP_CB_") for o in h["ops"]):
                return None
            whys = [compound_why(T, R, prog, o) for o in h["ops"]
                    if T.ops.get(o) is not None]
            bad = [w for w in whys if w]
            return bad[0] if bad else None
        if h["proc"]:
            try:
                c2 = S.canon(T, f"{prog}:{h['proc']}")
            except (xdr.XdrError, ValueError):
                return "not_in_table"
            return None if c2 in R["_canon"] else "no_role_row"
        return "proc_not_named"
    return None if c in R["_canon"] else "no_role_row"


def is_compound_op(T, key):
    prog, proc = key.split(":", 1)
    return prog.startswith("nfs4") and (T.ops.get(proc) is not None)


def callback_steps(T, R, keys):
    cb = [k for k in sorted(keys)
          if k.split(":", 1)[0] in ("nfs4-cb",) or k.split(":", 1)[0] in CB_ALIAS
          or re.search(r"\bCB_[A-Z_]+|GRANTED(?:_MSG)?\b", k)]
    if not cb:
        return ""
    return chr(10).join([
        "## Callbacks - calls the server makes **to us**", "",
        f"this candidate's premise has a callback in it: {', '.join('`' + k + '`' for k in cb)}", "",
        "the harness becomes the listening side. **The target is the code where the server handles our answer.**", "",
        "  1. `{\"action\": \"listen\", \"conn\": \"cb\", \"prog\": \"nfs4-cb\"}` — "
        "it opens a port and registers with rpcbind (for NFSv4 registering is not required).",
        "  2. it tells the server where to call -",
        "     · **4.0**: write `\"listener:cb\"` in the `callback.cb_location.na_r_addr` of "
        "`OP_SETCLIENTID`, `\"listener_netid:cb\"` in `na_r_netid` and "
        "`\"listener_prog:cb\"` in `callback.cb_program` - the runner "
        "substitutes the real address and port (the port is decided at run time).",
        "     · **4.1**: the callback comes **on the same connection as the request**. Set "
        "`CREATE_SESSION4_FLAG_CONN_BACK_CHAN` in the `csa_flags` of `OP_CREATE_SESSION` and "
        "set the `conn` of `await_callback` to **that connection's name**.",
        "  3. `{\"action\": \"await_callback\", \"conn\": \"cb\", "
        "\"timeout_s\": 25, \"cb_reply\": {...}}` - it receives one and answers.",
        "",
        "**Declare the answer** with `cb_reply` (lifting it into a seed field lets the mutator shake it):",
        "",
        "  · `status` - the status of the whole CB_COMPOUND (`NFS4_OK` by default)",
        "  · `op_status` - the status of the op result (say `NFS4ERR_DELAY`)",
        "  · `seq` - overrides for what CB_SEQUENCE sends back "
        "(`csr_sequenceid` · `csr_slotid` · `csr_highest_slotid` ...). Left unwritten, it sends "
        "**the received values back as they are**",
        "  · `raw` - uses the hex bytes as the body as they are (an answer the table cannot build)",
        "",
        "an asynchronous NLM answer is not a callback program - when the server sends "
        "`GRANTED_MSG`, we send `nlm4:NLMPROC4_GRANTED_RES` or "
        "`nlm4:NLMPROC4_TEST_RES` as an **ordinary step** (there is a role row for it).",
        ""])


def premise_steps(T, R, keys):
    rows = []
    for key in sorted(keys):
        h = S.proc_hint(key)
        if not (h["auth"] or h["action"] or h["ops"] or h["why"]):
            continue
        if h["proc"] and not (h["auth"] or h["action"] or h["ops"]):
            continue
        if (h["ops"] and not (h["auth"] or h["action"])
                and is_compound_op(T, key)):
            continue
        rows.append((key, h))
    if not rows:
        return ""
    out = ["## Premise steps - what the record wrote in the procedure field", "",
           "the record mixes premises into the procedure field. **Leaving those steps out makes "
           "the measurement meaningless**. The harness language **does** have a place "
           "for them:", "",
           "| what the record wrote | what to write in the harness |", "|---|---|"]
    for key, h in rows:
        out.append(f"| `{key}` | {h['why']} |")
    out += ["",
            "the fields that can be used:",
            "",
            "  · `auth`: `\"sys\"` (default) · `\"null\"` · `\"tls\"` (an AUTH_TLS NULL probe) "
            "· `\"gss_init\"` (RPCSEC_GSS INIT - a hex token can go in `gss_token`)",
            "  · `action`: `\"open\"` · `\"close\"`(FIN) · `\"reset\"`(RST) · "
            "`\"reconnect\"` · `\"wait\"` (`repeat` is in seconds) - these are **not RPC steps** and "
            "carry no `prog` or `proc`. What picks the connection is the step's `conn`",
            "  · `action: \"listen\"` / `\"await_callback\"`: listen for a call the server makes "
            "**to us** (NLM's GRANTED_MSG, NFSv4's CB_*)",
            "  · an asynchronous NLM answer is an ordinary step - write it as a procedure like "
            "`nlm4:NLMPROC4_TEST_RES` (there is a role row: `cookie`=nonce · `stat`=fixed)",
            ""]
    return chr(10).join(out)


def op_table(T, R, keys):
    out = []
    for key in sorted(keys):
        _prog, op = key.split(":", 1)
        meta = T.ops.get(op) or {}
        roles = (R.get("ops") or {}).get(op) or {}
        out.append(f"  {op}  (op number {meta.get('number')}"
                   + (f", may be the first op" if T.op_first_allowed(op) else "")
                   + (f", needs a handle" if T.op_needs_fh(op) else "")
                   + ")")
        if not roles:
            out.append("    (it has no arguments)")
        for p, role in roles.items():
            who = "harness" if role in S.HARNESS_FILLS else "seed"
            out.append(f"    {p:30s} role={role:14s} filled_by={who}")
    return "\n".join(out)


def field_table(T, R, procs):
    out = []
    for key in sorted(procs):
        prog, proc = key.split(":", 1)
        try:
            paths = T.arg_paths(prog, proc)
        except Exception as e:
            out.append(f"  {key}  - not in the table: {e}")
            continue
        try:
            status = T.result_status(prog, proc)
        except Exception:
            status = None
        if status:
            out.append(f"  {key}   the values expect can take: " + ", ".join(sorted(status)))
        else:
            out.append(f"  {key}   (it returns no status - do not set expect)")
        note = T.shared_note(prog)
        if note:
            out.append(f"    the procedure table of {prog}: {note}")
        try:
            roles = R["_canon"].get(S.canon(T, key)) or {}
        except Exception:
            roles = R["procs"].get(key) or {}
        for p, spec in paths.items():
            role = roles.get(p, "?")
            vals = ""
            if spec.get("domain"):
                vals = "  values: " + ", ".join(sorted(spec["domain"]))
            who = "harness" if role in S.HARNESS_FILLS else "seed"
            bound = ""
            if isinstance(spec.get("max"), int) and spec["max"]:
                bound = f"  at most {spec['max']} bytes"
            elif isinstance(spec.get("size"), int) and spec["size"]:
                bound = f"  exactly {spec['size']} bytes"
            out.append(f"    {p:24s} {spec['kind']:10s} role={role:14s} "
                       f"filled_by={who}{bound}{vals}")
    return "\n".join(out)


def prompt(rec, T, R):
    h = rec["hypothesis"]
    trig = [s for s in (h.get("trigger") or []) if s.get("how") == "rpc"]
    used = {f"{s.get('prog')}:{s.get('proc')}" for s in trig}
    available = sorted((R.get("teardown_ok") or {}).get("procs") or [])
    L = []
    A = L.append
    A(f"# Candidate {rec['cand_id']} - filling in the harness and seed values")
    A("")
    A("## The record")
    A(f"cand_id: {rec['cand_id']}")
    A(f"class: {h.get('class')}")
    A(f"location: {json.dumps(h.get('location'), ensure_ascii=False)}")
    A(f"rank: {rec.get('rank')}")
    _f = rec.get("fact") or {}
    A(f"gate: {_f.get('gate')}  ({_f.get('gate_src')})"
      + (f"  bypass: {_f['bypass']}" if _f.get("bypass") else ""))
    A("")
    for k in ("attacker_input", "target_value", "missing_check", "impact"):
        if h.get(k):
            A(f"{k}:\n  {h[k]}")
    A("")
    A("preconditions:")
    for p in h.get("preconditions") or []:
        A(f"  - silent={p.get('silent')}  {p.get('what')}")
        if p.get("why"):
            A(f"      why: {p['why']}")
    if any(ALLOC_PRECOND.search(f"{x.get('what') or ''} {x.get('why') or ''}")
           for x in h.get("preconditions") or []):
        A("  ^ **there is a premise that an allocation or a credential acquisition has to fail.** That cannot")
        A("    be made with a request - write `oracle.kind` as `inject` and put the **dedicated")
        A("    slab cache** of that allocation in `inject.target` (the \"slab caches of the lab\" list above,")
        A("    with `inject.error` 0). An allocation with no dedicated cache (the shared kmalloc-*) becomes a global")
        A("    failure and kills the server, so the machine refuses it - then write in `notes` that the premise")
        A("    cannot be made in this lab. **With only a sanitizer oracle written,")
        A(" that error path does not run one line** - with no sanitizer report and no")
        A("    assertion there is nothing to judge.")
    A("")
    A("teardown (prose):")
    A(f"  {h.get('teardown')}")
    A("")
    A("oracle:")
    for o in rec.get("oracle") or []:
        A(f"  kind: {o.get('kind')}")
        A(f"  match: {o.get('match')}")
    if rec.get("_oracle_default"):
        A("  (this oracle is **a default attached by class** - the oracle field of the S1")
        A("   record was empty. You decide it in `oracle` below)")
    A("")
    A("## The steps (the path the record wrote - it can be changed)")
    A("this is the record's trigger. As long as it reaches the same target function, **the procedures and")
    A("the make-up of the steps can be changed** - if you know a better path, take it. What changed stays in")
    A("the harness, and if it misses, S3's reach measurement catches it.")
    for i, s in enumerate(trig):
        A(f"steps[{i}]  how={s.get('how')}  prog={s.get('prog')}  proc={s.get('proc')}")
        if str(s.get("prog") or "").startswith("nfs4") and \
                str(s.get("proc") or "").startswith("OP_"):
            A(f"  -> write this step as a COMPOUND step: proc=\"COMPOUND\", "
              f"ops=[{{\"op\": \"{s.get('proc')}\", \"expect\": \"NFS4_OK\"}}]"
              + (" (it is 4.1+, so **the first op is OP_SEQUENCE**)"
                 if nfs4_minor(str(s.get("prog") or "")) >= 1 else ""))
        if CB_REPLY_PROC.search(str(s.get("proc") or "")) or \
                CB_REPLY_PROC.search(str(s.get("what") or "")[:120]):
            A("  -> **answering a callback the server makes to us is not a `proc`.**")
            A("    After `action: \"listen\"` (prog picks the callback program - it opens")
            A("    a port and registers with rpcbind), an `action: \"await_callback\"`")
            A("    receives one and **answers**. Writing something like \"TEST_RES reply\"")
            A(" in proc has the machine refuse it, as there is no such procedure.")
        if "OP_OPEN" in str(s.get("proc") or "") or \
                "deleg" in (str(s.get("what") or "") + str(s.get("path") or "")).lower():
            A("  -> **to be given a delegation, the callback path has to be alive.**")
            A("    nfsd does not give a delegation to a client it cannot call back")
            A("    (for example: `<fn>`, `<file>:<line>`). The means differ")
            A("    by version:")
            A("    · **NFSv4.1+**: the back channel comes back **on the same connection** -")
            A("      turn CONN_BACK_CHAN(2) on in the `csa_flags` of CREATE_SESSION and")
            A("      put one AUTH_SYS entry in `csa_sec_parms`. **Do not use listen or")
            A("      await_callback** - the runner answers the CB_* that come on that")
            A("      connection itself. The kernel keeps the cb_state of a session client")
            A("      at UNKNOWN as \"assume it is fine\", so there is no need to wait for a")
            A(" CB_NULL response either. (measured: nfsd did not call the")
            A("      listen registered with rpcbind, so await_callback threw away")
            A("      25 seconds.)")
            A("    · **NFSv4.0**: the callback goes to a port on the client side -")
            A("      put `listen` -> `await_callback` together with the cb_location of")
            A("      SETCLIENTID.")
        A(f"  what: {s.get('what')}")
        if s.get("path"):
            A(f"  path: {s.get('path')}")
    A("")
    A("## Response fields (the paths for the field and predicate of an assert oracle)")
    A("write them with `resp.` in front. The status is `status`, the leftover bytes are `undecoded`,")
    A("and an op of a COMPOUND is pointed at **by name** - `resp.ops[OP_READ].status`,")
    A("`req.ops[OP_READ].count`. The number is the builder's to set (inserting a session op in")
    A("front shifts the numbers) - **do not add it up yourself.** If the name is not in that step,")
    A("the static check refuses it.")
    A("there are two sizes to tell apart - **`recv_bytes` is the byte count of the response the server sent**,")
    A("and `sent_bytes` is the byte count of **the request we sent**. Write an assertion like \"the response")
    A("goes over the limit that was asked for\" with **`recv_bytes`**. `resp.sent_bytes` is a combination whose")
    A("meaning disagrees with itself, so the static check refuses it.")
    for i, s in enumerate(trig):
        pg, pc = s.get("prog"), s.get("proc")
        if str(pg or "").startswith("nfs4"):
            A(f"steps[{i}]  {pg} COMPOUND - the result is an array of ops. "
              f"Judge it with `ops[j].status`")
            continue
        try:
            _p, _v, _n, _a, res = T.proc(pg, pc)
            paths = sorted({x["path"] for x in T.op_leaves(res) if x.get("path")})
        except Exception:
            A(f"steps[{i}]  {pg} {pc} - the result type could not be read from the table")
            try:
                _alt = proc_alts(T, pg, pc)
            except Exception:
                _alt = []
            if _alt:
                A(f"  -> it cannot be written with this version. **The versions that can write "
                  f"the same procedure**: "
                  + " · ".join(f"{a}:{b}" for a, b in _alt[:6])
                  + ". If it enters the same server function the target is unchanged - write it "
                    "with that version instead.")
            continue
        if not paths:
            A(f"steps[{i}]  {pg} {pc} - the result is void (there are no response fields)")
            continue
        A(f"steps[{i}]  {pg} {pc} → {res}")
        A("    " + " · ".join(f"resp.{p}" for p in paths[:40]))
    try:
        _sl = PROBEO.nfs_slab_caches(os.environ.get("KERNEL", "kasan"))
    except Exception:
        _sl = []
    if _sl:
        A("")
        A("## The slab caches of the lab (names that can go in a probe's `slab:<cache>`)")
        A("  " + " · ".join(_sl))
        A("  the object count is the active objects in `/proc/slabinfo`, read **before and after** the run")
        A("  (`slab.before` · `slab.after` · `slab.delta`).")
    try:
        _ij = INJECTO.allow_list(os.environ.get("KERNEL", "kasan"))
    except Exception:
        _ij = []
    if _ij:
        _near = [f for f in _ij if f.startswith(("nfs", "svc", "rpc", "xdr", "lockd",
                                                 "nlm", "vfs", "file", "lock"))]
        A("")
        A("## The fault injection points of the lab (functions that can go in an inject's `target`)")
        A(f"  {len(_ij)} in all - the list is "
          f"`0_Pipeline_Preparation/evidence/error_inject."
          f"{os.environ.get('KERNEL', 'kasan')}.txt` (a machine compares against it).")
        _sys = tuple(("__x64_sys_", "__ia32_sys_", "__ia32_compat_sys_",
                      "__x64_compat_sys_", "__se_sys_", "__do_sys_"))
        _gen = [f for f in _ij if f not in _near and not f.startswith(_sys)]
        _nsys = len(_ij) - len(_near) - len(_gen)
        if _near:
            A("  on our surface: " + " · ".join(_near[:30]))
        A("  general paths: " + (" · ".join(_gen[:24]) if _gen else "none"))
        A(f"  the other {_nsys} are system call entries (`__x64_sys_*` and the like) - **not our"
          f" paths.** nfsd runs in a kernel thread.")
        A("  given a slab cache name, **failslab** fails that cache only")
        A("  (the \"slab caches of the lab\" list above).")
    A("")
    A("## The lab")
    A(f"  server {LAB['server']} · export {LAB['export']} · target file {LAB['file']}")
    _fx = LAB.get("files") or {}
    _md = LAB.get("modes") or {}
    if _fx:
        A("  the fixtures inside the export (only these three - any other name your steps have to make):")
        for _k, _n in sorted(_fx.items()):
            A(f"    {_n}  ({_k})" + (f"  permissions {_md[_n]}" if _md.get(_n) else ""))
        if _md.get(_fx.get("wronly")):
            A(f"    -> `{_fx['wronly']}` **can be written but not read**: "
              f"it is {_md[_fx['wronly']]} and root_squash makes it nobody(65534), so the other "
              f"bits (`-w-`) apply. A premise that needs \"a credential that can write but is refused "
              f"a read\" is made with this file.")
    A(f"  in-export address {LAB['in_export']} · out-of-export address {LAB['out_of_export']}")
    if LAB.get("in_export2"):
        A(f"  second in-export address {LAB['in_export2']} - `src: in_export2`. "
          f"Since nlm_host matching is per IP (fs/lockd/host.c:387-403), this is the only way to look "
          f"like **a different host** to the server. A different caller_name does not split "
          f"the host")
    A(f"  authentication AUTH_{LAB['auth'].upper()} · default caller_name {LAB['caller_name']}")
    A("  how the handle is obtained:")
    for k, v in LAB["fh_methods"].items():
        A(f"    {k}: {v}")
    if LAB.get("constraints"):
        A("")
        A("## The constraints of the lab (break one and the measurement is impossible)")
        for c in LAB["constraints"]:
            A(f"  - {c}")
    A("")
    op_keys = {k for k in used if is_compound_op(T, k)}
    proc_keys = used - op_keys
    if proc_keys:
        A("## The fields these steps use")
        A(field_table(T, R, proc_keys))
        A("")
    _ps = premise_steps(T, R, used)
    if _ps:
        A(_ps)
    _cb = callback_steps(T, R, used)
    if _cb:
        A(_cb)
    if op_keys:
        A("## COMPOUND ops - the ops these steps use and their fields")
        A("")
        A("the `prog: nfs4.x` and `proc: OP_*` of the fixed steps above are **ops inside a COMPOUND**.")
        A("Set the step to `proc: \"COMPOUND\"` and put the op in `ops` - see the `ops`")
        A("description under `what to give`.")
        A("")
        A(op_table(T, R, op_keys))
        A("")
        A("  put an **OP_PUTFH** in front of an op that needs a handle. The only ops that can be")
        A("  used as helpers are **the ones that need no value returned by the server**:")
        free = sorted(op for op, m in (R.get("ops") or {}).items()
                      if not any(r == "server_state" for r in m.values()))
        A("    " + ", ".join(free))
        A("")
        A("  the ops below hold **a value the server returns** (clientid · stateid · sessionid)")
        A("  in their arguments and cannot be used yet. Writing a literal has the server refuse it and")
        A("  nothing is measured (the static check blocks it):")
        srv = sorted(op for op, m in (R.get("ops") or {}).items()
                     if any(r == "server_state" for r in m.values()))
        A("    " + ", ".join(srv))
        A("")
        A("  **minorversion is set by the step's prog** - with `nfs4.0` it is 0.")
        A(" Measured: v4.0 runs with no session. Written as `nfs4.1`, the server")
        A("  returns NFS4ERR_OP_NOT_IN_SESSION and nothing is measured -")
        A("  if the same hypothesis can be written for v4.0, **write it that way.**")
        A("")
    A("## The procedures that can be used in teardown")
    A("  **NFSv4 has one procedure, COMPOUND** - what cleans up is an op. "
      "Write `proc: \"COMPOUND\"` and `ops` in the `teardown` entry "
      "(OP_CLOSE·OP_DELEGRETURN·OP_LOCKU·OP_FREE_STATEID·OP_DESTROY_SESSION·"
      "(only an **op that clears state**, like OP_DESTROY_CLIENTID). For NLM, `ops` is an empty array.")
    A("  " + ", ".join(available))
    A("")
    sc = LAB.get("server_concurrency") or {}
    if sc:
        if not S.is_race(rec):
            A("<!--trim 3-->")
        A("## What really runs concurrently in the server (read this if it is a race candidate)")
        A("")
        A(f"  lockd service threads: {sc.get('lockd_threads')}")
        A(f"  {sc.get('_lockd_why', '')}")
        A("")
        A(f"  contexts that run concurrently with lockd: {sc.get('concurrent_with_nlm')}")
        A(f"  {sc.get('_concurrent_why', '')}")
        A("")
        A("  so a race is expressed one of two ways.")
        A("")
        A("    (1) overlap with an nfsd request - put an nfs3 step in `contend`.")
        A("       It is an NFS request for the same file, so an nfsd thread handles it,")
        A("       and that thread **really does run concurrently** with the lockd thread.")
        A("    (2) overlap with an rpciod callback completion - put a **blocking lock**")
        A("       in front (block=true, expect NLM4_BLOCKED). When it is granted later the server")
        A("       sends GRANT_MSG and that completion runs on rpciod.")
        A("       That window is set by the callback's soft timeout - there is no knob.")
        A("")
        A("  **Giving only NLM steps the same overlap does not overlap them.** Only the transfer")
        A("  overlaps and the handling is serial. Given that way, S4 does not shake that candidate.")
        A("")
        A("  And **`repeat` alone does not widen the window.** `repeat` repeats that")
        A("  step only, so if the step that builds the state (a LOCK and so on) is outside it,")
        A(" **from the second round on there is nothing to race with** - the step that")
        A("  builds the state runs once and every repeat after it has nothing to act on.")
        A("")
        A("  That is what `repeat_blocks` is for - it repeats **from the step that builds the state")
        A("  through the race** as one block.")
        A("")
        A("    {from: 0, to: 2, times: 20, why: \"steps[0] makes the lock and\"")
        A("     \" steps[1..2] race with it\"}")
        A("")
        A(" **The limit on `times` and `repeat` is 256.** Without a limit one candidate")
        A("  takes the round's whole budget, and the transcript grows into thousands of")
        A("  fields - too large for the judging prompt to hold.")
        A("  Going over has the schema refuse the whole output.")
        A("")
        A("  Steps inside a block carry no `repeat` (it would be counted twice).")
        A("  An overlap group has to fit inside one block.")
        A("")
        if not S.is_race(rec):
            A("<!--trim 3-->")
        A("## The procedures that can be used in `contend` (the contending step)")
        A("  " + ", ".join(contend_procs(T, R)))
        A("")
        A("  the fields follow the same rules as the table below. A role=handle field like")
        A("  `file.data` is filled by the harness - do not put it in `args`.")
        A("")
        A("  **The value of a `varopaque` or `fixopaque` field is hex** - two characters are one byte.")
        A("  It is the same rule as a slot. So for NFSPROC3_WRITE the byte length of `count` and")
        A('  `data` has to **match** - for example count=4 · data="41414141".')
        A("  If they disagree the kernel refuses it with GARBAGE_ARGS and the contending step is sent")
        A("  and does nothing (the static check blocks it).")
        A("")
        A(field_table(T, R, contend_used(T, R)))
        A("")
    A("## The log oracle - the lines the kernel prints right there")
    A("")
    A("all three labs are built with `CONFIG_SUNRPC_DEBUG=y` and `CONFIG_NFS_DEBUG=y`"
      "(measured) - turning on the `sunrpc.{nfsd,nfs,rpc,nlm}_debug` mask prints the `dprintk` of the "
      "decode, state transition and error sites into dmesg.")
    A("  `oracle.kind: \"log\"` · `match`: a regex for a line that fires **only on that trigger** · "
      "`debug`: the modules to turn on (**narrowly**, from nfsd · nfs · rpc · nlm) · `control`: the normal-value variant.")
    A("  the verdict is made with the control - it is a report only when it fires under the trigger "
      "and **does not fire under the control**. If both fire, this input is not the cause.")
    A("  turning the mask on widely floods the log and shakes the verdict (the limit is 20,000 lines).")
    A("")
    A("## The time axis - this is how timing and concurrency are written")
    A("")
    A("if a race, an expiry or GC is the premise, **there is a place to write time.** S4 shakes this axis:")
    A("  · an `action: \"wait\"` step - its `repeat` is **in seconds** (it stops right there). "
      "Put it where a timer, an expiry, grace or GC is waited for.")
    A("  · an `action: \"open\"` step - its `repeat` is **the number of connections to open** "
      "(name, name#2, ...). Write it this way if concurrent connections are needed.")
    A("  · the same `overlap` name on the two steps to overlap + **different `conn`s** - that group is "
      "encoded together and sent at the same time.")
    A("  · `repeat_blocks` - repeats from the step that builds the state through the race as one block "
      "2-256 times (it opens the window several times).")
    A("  pointing at that step with `kind: \"repeat\"` in `mutation.axes` has S4 "
      "shake the value. Even unwritten, S4 shakes the wait and open steps and the overlap window itself.")
    A("")
    A("## Common refusals (read these first - like this it does not get into the measurement)")
    A("")
    A("1. **If the premise is a race, write what overlaps.** If the class is concurrency, or the premise "
      "says concurrent, race, another thread or in-flight, **one of** `contend`, "
      "`repeat_blocks` or the same `overlap` on two steps **has to be there**. "
      "With all three empty the steps run one after another and no race window opens.")
    A("2. **Only what clears state goes in teardown.** Anything outside the \"procedures that can be "
      "used in teardown\" list above is refused - for NFSv4 only a **clearing op** like "
      "OP_CLOSE·OP_DELEGRETURN·OP_LOCKU·OP_FREE_STATEID·OP_DESTROY_SESSION·"
      "OP_DESTROY_CLIENTID in a `proc: \"COMPOUND\"`.")
    A("3. **Only ops that are in the table.** An op this kernel does not support, like OP_ILLEGAL, is "
      "refused.")
    A("4. **A COMPOUND step must not have an empty `ops`** - an empty COMPOUND has nothing "
      "to send.")
    A("5. **Write `prog`, `proc` and `as` on every step.** If the record left that place empty, "
      "**you** pick.")
    A("6. **`mutation.axes` has to be a seed field of that step** - a COMPOUND head "
      "field or a field taken from the response (role=server_state) cannot be shaken.")
    A("7. **A byte field or slot value is hex of even length** - like `\"41414141\"`. "
      "An odd length is refused (one character is half a byte).")
    A("")
    A("## What to give")
    A("")
    A("**`oracle.kind: \"none\"` is the last resort.** To pick it, write "
      "**one line each** on why it does not work in the five fields of "
      "`oracle.no_oracle_why` (sanitizer · assert · probe · leak · inject). An empty one has the static check refuse it.")
    A("a machine compares those reasons with **the measured lab facts written above** - the injection point list · "
      "the slab caches · kmemleak being on · which sanitizer the lab has on · the response fields of this procedure. "
      "A 'there is none' that disagrees with a fact is asked again with that fact attached. Reasoning is not questioned.")
    A("")
    A("""One JSON object. The schema is schemas/gen.json.

  identity   the identity declarations. `name` is what the `as` of steps refers to.
             caller_name · src(in_export | in_export2 | out_of_export) · port(privileged |
             unprivileged). If the record names an unprivileged source port as the attacker
             input, set that identity's port to unprivileged. Do not write it in the conn name.
             preconditions asking for "the same remote address" means one identity.
  slots      the identity slot names. A role=identity_slot field refers to one as '$name'.
             If the record wants different owners, declare that many slots.
  steps      prog · proc · as · conn · expect · overlap · repeat · args on each step.
             prog · proc are the RPC that step sends. To keep the "steps" above as they are,
             write them as they are (an empty string also means "as the record has it"), and **another
             procedure, another count or another order that reaches the same target function is allowed.**
             When changing them, use only procedures from the "fields these steps use" table.
             overlap is the group name of steps sent at once (empty when none overlap).
             The same group must be on different conns and must share a repeat.
             repeat is how many times that step is sent - 20-50 for a race, otherwise 1.
             expect is the status the record's trigger prose names with "require X".
             It must be one of the 'values expect can take' above. A procedure returning
             no status gets an empty string for expect.
             args takes only filled_by=seed fields. A filled_by=harness field does not go in.
             If a premise says to use the same connection, make conn the same.
  auth       the **RPC credential** of this step. Empty is AUTH_SYS (what the lab's export uses).
               null      sent with no credential
               tls       an **AUTH_TLS NULL probe** (RFC 9289) - it sees whether the server
                         takes STARTTLS. The authentication layer sits **in front of** the service code
               gss_init  an **RPCSEC_GSS INIT** (RFC 2203) - it carries a token in the body
                         and enters the token-parsing path of svcauth_gss.
                         The token is `gss_token` (hex); empty gives a short probe token
             tls and gss_init attach **only to the NULL procedure** (proc: "NULL").
  action     **a connection-action step.** It sends no RPC - empty is an ordinary step.
               open       opens a connection by that name (repeat N opens N together:
                          name · name#2 ...). prog picks the port
               close      closes it with a FIN
               reset      breaks it off with an **RST** (no half-close)
               reconnect  closes it and opens it again under the same name
               listen     **opens a port for the server's callbacks** - prog picks the
                          program (nlm4, say) and registers with the local rpcbind. The server
                          asks rpcbind for the callback port
               await_callback  waits for one callback and **answers it** (as with an NLM GRANTED_MSG,
                          a call the server makes to the client). A hypothesis about a blocked
                          lock being released is written listen -> lock -> block(block=true) -> release ->
                          await_callback, in that order
               wait       **stops right there.** In this step `repeat` is in **seconds**
                          (1-256). If the premise wants "after a timeout" · "after it expired" · "after
                          GC ran" · "after half the lifetime has passed", write it as this step
                          - sending nothing until then is the input.
                          conn may be left empty. One run's total wait is capped at
                          120 seconds, so split it within that
             An action step carries no proc, args, ops or expect.
             **The server carries state per connection** - an NFSv4.1 session is
             bound to the connection CREATE_SESSION went on, and lockd's nlm_host and nfsd's
             nfsd4_conn are cleaned up when it breaks. To write "used after it broke",
             this step is needed. Sending on a particular connection is just the step's `conn`.
  ops        put it **only on an NFSv4 COMPOUND step** (`proc: "COMPOUND"`). If a step above
             says `prog: nfs4.x` · `proc: OP_*`, that means **an op inside a
             COMPOUND** - set the step's prog to `nfs4.x`, its proc to `COMPOUND` and
             put that op in `ops`. One step = one RPC still holds (a COMPOUND is
             one RPC). On a step of another procedure, put an **empty array**.
             **The session and SEQUENCE are the harness's - write only the ops you shake.**
             For 4.1 and 4.2 EXCHANGE_ID -> CREATE_SESSION -> SEQUENCE+RECLAIM_COMPLETE, and
             in 4.0, when an op needing a clientid like OPEN or LOCK is used, SETCLIENTID ->
             SETCLIENTID_CONFIRM, go in **front, by the builder.** If a 4.1+ COMPOUND's first op
             is not SEQUENCE, a SEQUENCE goes in front too. So steps[0] may simply say
             `ops=[OP_OPEN, OP_WRITE]`.
             **A missing field is filled with its type default too** (0 · an empty array · an empty string ·
             a union's default arm). Write only what you shake - except that a field `mutation.axes`
             points at must be in the seed (that place is not filled for you).
             Written out, it is used **as written** (with CREATE_SESSION or SETCLIENTID already there
             the builder leaves it) - if making the session is the hypothesis, write it so:
               steps[0] COMPOUND ops=[OP_EXCHANGE_ID]
               steps[1] COMPOUND ops=[OP_CREATE_SESSION]
               steps[2] COMPOUND ops=[OP_SEQUENCE, OP_RECLAIM_COMPLETE]
               steps[3] COMPOUND ops=[OP_SEQUENCE, ...the op you really want...]
             **A RECLAIM_COMPLETE comes before a stateful op like OPEN or LOCK** -
             without it the server refuses with NFS4ERR_GRACE (RFC 5661 18.51.3, measured).
             The ops sendable outside a session are EXCHANGE_ID · CREATE_SESSION ·
             BIND_CONN_TO_SESSION · DESTROY_SESSION only (for anything else the server
             returns NFS4ERR_OP_NOT_IN_SESSION - measured).
             **An OPEN must come before an op using a stateid.** The stateid of LOCK · READ · WRITE ·
             CLOSE · COPY · SETATTR is bound from the OPEN response - with no OPEN
             step in front there is nothing to bind and the run ends run=setup_failed.
             For 4.1+ the builder adds a `SEQUENCE+PUTFH+OPEN(CLAIM_FH)` step, but
             **in 4.0 you write it** (open the name with CLAIM_NULL, through OPEN_CONFIRM
             as well). The lock_stateid of LOCKU is given by the **LOCK**.
             **The runner hands out the slots.** The sa_slotid · sa_sequenceid ·
             sa_highest_slotid of SEQUENCE are role=server_state - COMPOUNDs sent at once
             must use different slots, and only the sender knows that allocation.
             **Do not write a value the server gives.** A role=server_state field above
             (clientid · sessionid · stateid · seqid) is **taken from the earlier response and
             filled by the runner** - in `args` it is refused. **One exception**: if
             **guessing** that value is the hypothesis, `"predict:<hex>"` (that value as is) or
             `"predict:+N"` · `"predict:-N"` (added to the value collected) can be written too.
             "generation number 0 is accepted" · "the opaque id cycles" are written
             that way. Whether the guess held stays in the transcript's `predictions`, and a wrong
             one does not stop the run - `matched: false` is that fact. So EXCHANGE_ID->
             CREATE_SESSION->SEQUENCE and OPEN->READ/WRITE/CLOSE simply follow on.
               ops[j].op      the op name (only from the "COMPOUND op" table below)
               ops[j].expect  the status that op returns. **Read per op** - the COMPOUND
                              status is the first failing op's, so it cannot say what
                              the later ops got. It may be left out
             To use an op needing a handle ("needs a handle" below), **put an OP_PUTFH
             in front.** The server carries a current handle inside a COMPOUND, and empty
             means NFS4ERR_NOFILEHANDLE. The `object` of OP_PUTFH is role=handle, so
             the harness fills it - it does not go in `args`.
             **A union field is written out flat.** The discriminator is `<field>.<discriminator>`, the chosen
             arm's field `<field>.<arm>....`. For example - an OPEN as NOCREATE and CLAIM_NULL:
               "ops[0].openhow.opentype": "OPEN4_NOCREATE",
               "ops[0].claim.claim": "CLAIM_NULL",
               "ops[0].claim.file": "6c66"        (= the hex of "lf")
             Choosing a discriminator requires **only that arm's fields**.
             **Do not put `user.` on an xattr name** - `sa_key` · `ga_name` ·
             `ra_name` are names **inside** the user namespace and the server adds
             the prefix itself (RFC 8276). Measured: written as `user.t1`,
             the server ended up with `user.user.t1`. Write it plainly, like `t1`.
             **A name field is a byte field too** - `oldname` · `newname` · `component` ·
             `file` · `owner.owner` and any field taking a name go in hex
             (two characters are one byte). For example: the target file `lf` is `6c66`,
             `lk2` is `6c6b32`. Written as characters, the machine refuses it.
             **An array field is a JSON array** - empty is `[]`, a bitmap like `[3]`.
             An op's value goes in `args` under the key **`ops[j].<field>`**. For example:
               "args": {"ops[1].locktype": "WRITE_LT", "ops[1].offset": 0,
                        "ops[1].length": 1, "ops[1].owner.clientid": 0,
                        "ops[1].owner.owner": "$owner_a"}
  oracle     **what this candidate is judged by.** kind · sanitizer · why · control.
             ── **the control variant is required, whatever the kind**:
                `control: {step?, why: why that is a normal value,
                           args:  [{path: "the field name", value: the normal value}, ...],
                           slots: [{name: "the slot", value: the normal value}, ...]}`
                (**an array of pairs** - the schema takes no object of arbitrary keys)
                = **a seed from the same harness with only the trigger's field at a normal value.**
                The machine runs that seed once more to tell what fires only under the trigger.
                **Do not drop the harness over the control** - if there is none, or it has
                the same bytes as the trigger, **only the control is dropped** and the harness is taken.
                Write it anyway: a pair with no control can be told only with 'the harness
                before the mutation', and if the lab gives the same signature it **cannot be confirmed**. If
                it really cannot be declared, it is `control: {"cannot": "<why it cannot>"}`. Why it is required: when the harness itself
                already produces the report, the 'harness before the mutation' control fires
                every time, and then "what the mutation made" and "what fires whenever the
                harness runs" **cannot be told apart.**
             The oracle in the record above is a default and **you decide it.** Success is a
             defect verified by a machine oracle - of the five kinds pick **the one that can
             really observe this defect**. Do not filter by the kind of defect.
               sanitizer  the kernel prints a report. Then pick the kernel in the
                          sanitizer field - a memory error (use after free · out of bounds ·
                          null dereference · double free) is KASAN, a data race is KCSAN,
                          **undefined behaviour is UBSAN**, and **an uninitialised
                          value used is KMSAN** - branching on uninitialised memory,
                          using it as a length, or putting it in a response and sending
                          it out of the kernel. KMSAN cannot be on with KASAN or KCSAN,
                          so it is **a lab of its own**. match written as `BUG: KMSAN:
                          uninit-value in <function>` has the machine send it to
                          that lab
               assert     a response assertion - **the machine computes the expression.** Five fields:
                            step       the step number to judge (from 0)
                            field      the response field path (from the "response fields" table.
                                       `resp....` or `len(resp....)`)
                            predicate  **a comparison.** Put no natural language in it.
                                     Write **what a correct server has to satisfy**
                                     - not the defect condition.
                                       `<expr> <comparison> <expr>` (== != < <= > >=) or
                                       `<expr> in [<expr>, <expr>]`. A term is a number ·
                                       'a string' · a reference · len(reference), and a reference
                                       resp · req · status · ops · undecoded ·
                                       starts with sent_bytes.
                                       For example: `len(resp.resok.data) <= req.count`
                                             `recv_bytes <= req.ops[OP_READ].count`
                                             `status == 'NFS3ERR_INVAL'`
                                             `resp.resok.count in [0, req.count]`
                                       **A false expression means the assertion broke.**
                                       The path in field has to appear in the expression
                            spec       the basis - an RFC clause or the kernel code's intent
                                       (file:line). **Without it the static check refuses it**
                            control    **the control variant** - the same harness with the trigger
                                       value alone at a normal one:
                                       {step?, why: …,
                                        args: [{path, value}, …],
                                        slots: [{name, value}, …]}
                                       a field name, and an op, is written **by name** here too
                                       (`ops[OP_READ].count`)
                                       It is a report only when the trigger violates it and **the control satisfies**
                                       it. A control that is satisfied is
                                       **what makes a hit a report** - so
                                       the control is part of the verdict
               probe      **observing kernel state - the machine computes the expression.** It attaches
                          through the server guest's tracefs kprobe_events. The fields:
                            attach  `kprobe:<function>` · `kretprobe:<function>` ·
                                    `tracepoint:<subsys>:<name>` ·
                                    `slab:<cache name>`
                            read    [{name, expr}] - expr is `$retval`
                                    (kretprobe only) · `arg0`...`arg5` ·
                                    `arg0-><struct>.<field>` (the offset is taken by the
                                    machine with pahole - **do not write it by hand**) ·
                                    or a tracefs expression as it is
                            when    the step number the observation happens at
                            predicate  **the expression a correct server has to satisfy**
                                    - not the defect condition. For a candidate leaking a
                                    reference count, `slab.delta <= 0` is the expectation and
                                    `slab.delta > 0` is the defect condition (an inverted
                                    expression reads "satisfied" when the defect is there. The machine
                                    suspects it with the control and does not count it as a report).
                                    the references that can be used:
                                    `probe.n` · `probe.first.<name>` (before the work)
                                    · `probe.last.<name>` (after the work) ·
                                    `probe.delta.<name>` ·
                                    `probe.distinct.<name>` ·
                                    `probe.values.<name>` ·
                                    `slab.before|after|delta`
                                    For example: `probe.first.so_count ==
                                    probe.last.so_count` (the reference count before and after
                                    has to match) · `probe.distinct.ret == 2`
                                    (lookups of different inputs returning the same object
                                    make it 1) · `slab.delta <= 0`
                            spec · control  as for assert (the control is part of the verdict)
                          **It has to be a function that can be attached to** - a static, inlined
                          function is not in the kernel symbol table and kprobe refuses it. The
                          machine checks the build output (`nm`) and refuses the specification
                          when it is missing. Pick a **caller** whose symbol survives, or
                          use a tracepoint; for a leaking reference count,
                          the object count of `slab:<cache>` can judge it too - the cache
                          names that can be used are in "the slab caches of the lab" below
                          (a name not in that list is refused).
                          **With 0 hits it does not judge** - put a step that goes through
                          that function in steps
               leak       **kmemleak.** It runs only on the KASAN kernel (only that one
                          has DEBUG_KMEMLEAK). Per pair the machine does: clear ->
                          the trigger -> two scans -> compares the backtraces of what is left with
                          the target function. A 7.4 scan already confirms suspects with two internal
                          passes, so scan1 is diagnostic and it is a report **when it is in the final
                          scan2 and the stack goes through the target function**; a backtrace that was in the
                          baseline (before the trigger) is background. So the fields are `spec`
                          (which allocation is not freed, and why) and **control**
                          - attach, read and predicate are
                          null. A leak's control is "a normal value that does not make that
                          allocation, or that frees it properly".
                          **A leak where the object is still referenced and kmemleak misses it**
                          (only the reference count leaking) is not leak but `probe`
                          - read the count, or judge by whether the object count of
                          `slab:<cache>` grows after repeats
               inject     **it shows only with fault injection.** Set up with the kernel's
                          knobs (fail_function · failslab). The fields:
                            inject.target  the **function** to fail (only one in the
                                   kernel's ALLOW_ERROR_INJECTION list -
                                   the machine compares the list taken from the build and the lab
                                   and refuses it when absent) or a **slab cache name**
                                   **nfsd · sunrpc · lockd functions have no ALLOW_ERROR_INJECTION**
                                   (measured in the kernel) - injection has to go through the failslab of a
                                   cache's failslab or a general mm function from the
                                   list above. An NFS function name the machine refuses
                            inject.nth     which call to fail (from 1.
                                   The machine moves it to the kernel knob - it fails
                                   **once only** in that pair)
                            inject.error   the return value (negative. -12=-ENOMEM ·
                                   -5=-EIO · -28=-ENOSPC). 0 for a slab
                            inject.step    the trigger step the injection has to happen at
                            sanitizer      **what prints a report** after that failure
                                   (KASAN by default - fault injection is on in
                                   that kernel only)
                            spec           **which recovery path** that failure breaks
                            control - **with no injection**, the normal-value
                                   seed. The injection is not set up on the control run, so
                                   the control is "the same input · no injection"
                          The report makes the verdict - the injection is a condition, and that
                          pair is counted apart in RESULT as **"needs fault injection"**.
                          **It is not set up on the control run** (the same input, no injection)
             **UBSAN is on in this lab's KASAN kernel** (measured .config:
             UBSAN_BOUNDS · ARRAY_BOUNDS · SHIFT · BOOL · ENUM, with UBSAN_TRAP
             off, so it prints a report instead of dying) - so that class can be used.
             But **no
             integer overflow check exists** (UBSAN_INTEGER_WRAP is `depends on BROKEN`)
             - judge a sign or overflow defect with **a response assertion or state observation**.
             **kind=none means "none of the five kinds can see this defect", and
             that candidate is held back and nobody shakes it** - then write in why **why each
             kind does not work**. If you hesitate, it is not none.
  oracle_steps  **the step number the oracle judges** (from 0).
             If the record's oracle.match names one step's response, as in
             "fail if step 2 returns `<status>`", it is that step. It is **left out of the path check**
             and goes to the judge - so a kernel that refuses correctly does not become
             "the harness is wrong". With only a sanitizer oracle, an empty array.
  repeat_blocks  **it repeats as one block, from the step that builds the state through the race.**
             An empty array when it is not a race candidate.
             from · to · times · why.
               from    the first step that builds the state (from 0)
               to      the last step where the race ends
               times   how many times to repeat (2 or more)
               why     **why** this range **is one block**
             A step inside a block carries no `repeat`. It does not cut an overlap group.
  contend    **the contending step.** Not the record's path but what is sent to overlap with it.
             When it is not a race candidate (class=concurrency, or the record says race or concurrently),
             it is an **empty array**.
             prog · proc · as · conn · at · repeat · expect · args · why.
               at      which steps entry it overlaps (from 0). It goes as one group with that step
               conn    has to **differ** from that step's (one connection is ordered)
               repeat  has to **match** that step's (they go in step)
               why     what this step races with. If it cannot be written, leave it out
             `contend` does not stand in for steps - the path is steps'.
  teardown   the record's teardown prose as a list of steps. prog · proc · as · conn · args.
             Every slot steps used has to appear in teardown too.
  fh         one of the ways of getting a handle above. If prog is nlm1 or nlm3 it has to be nfs2_form.

The rules:
  Use only field names from the table above. An invented one fails the check.
  An enum field has to be one of the values listed above.
  Always write a role=fixed field, even at its default. **The same holds for teardown's steps.**
  The prog/proc/count/order of steps **may change** - what has to hold is reaching
    the **target function** the record names; the procedure is the means. If the path the
    record's trigger wrote cannot be done here, or a better one exists, change it and write
    the reason in one line in mutation.why.
  Put in no explanation or comment. Give the JSON only.""")
    return "\n".join(L)


def main(argv):
    if len(argv) < 3:
        sys.exit("usage: gen_prompts.py FOR_S2.jsonl OUT_DIR [CAND_ID ...]")
    src, dst = pathlib.Path(argv[1]), pathlib.Path(argv[2])
    only = set(argv[3:])
    T, R = S.load()
    bad = S.check_roles(T, R)
    if bad:
        print("the role table does not pass - no prompt is made:", file=sys.stderr)
        for b in bad:
            print(f"  {b}", file=sys.stderr)
        return 1
    rows = [json.loads(l) for l in src.read_text().splitlines() if l.strip()]
    if only:
        rows = [r for r in rows if r["cand_id"] in only]
    dst.mkdir(parents=True, exist_ok=True)
    skipped = []
    parked = []
    off = []
    off_dir = pathlib.Path(os.environ.get("OFF_PROFILE")
                           or (dst.parent.parent.parent / "off_profile"))
    _lab = LABJSON.load()
    for r in rows:
        h = r["hypothesis"]
        _op = OFFPROF.classify(r, needs_check_dir=off_dir / "needs_check")
        if _op:
            OFFPROF.record(off_dir, r["cand_id"], r, _op, "s2")
            off.append({"cand_id": r["cand_id"], "kind": _op["kind"],
                        "class": h.get("class")})
            continue
        need, _unknown = LABJSON.oracle_kernels(r.get("oracle"))
        if not need:
            _ks = sorted({(o.get("kind") or "sanitizer")
                          for o in (r.get("oracle") or [])} - {"sanitizer"})
            parked.append({
                "cand_id": r["cand_id"], "class": h.get("class"),
                "kernels_needed": [],
                "why": "oracle_kind_no_runner" if _ks else "no_sanitizer_kernel",
                "oracle_kinds": _ks,
                "rec": r,
                "detail": (f"the oracle kinds of this candidate are {_ks} - kinds "
                           f"oracle_policy.kinds in `lab.json` collects, but this round's "
                           f"S4 judges **kernel reports only** (there is no runner for "
                           f"that kind yet)"
                           if _ks else
                           "the oracle of this candidate routes to no kernel"
                           + (f" (patterns that cannot be routed: {_unknown})" if _unknown else
                              " (there is no oracle)"))
                          + ". **It was not measured, and this is not a refutation** - a round where the means "
                            "of judging it exists will pick it up",
                "oracle": r.get("oracle"),
            })
            continue
        if not any(LABJSON.kernel_enabled(k, _lab) for k in need):
            parked.append({
                "cand_id": r["cand_id"], "class": h.get("class"),
                "kernels_needed": need,
                "why": "oracle_needs_disabled_kernel",
                           "rec": r,
                "detail": f"the sanitizer oracle of this candidate requires the kernel {need}, and "
                          f"in `lab.json` they are all enabled=false. **It was not "
                          f"measured, and this is not a refutation** - a round that turns that kernel on will pick it up",
                "oracle": r.get("oracle"),
            })
            continue
        used = sorted({f"{s.get('prog')}:{s.get('proc')}"
                       for s in (h.get("trigger") or []) if s.get("how") == "rpc"})
        blocked = [(u, w) for u in used for w in [classify(T, R, u)] if w]
        if blocked and all(w == "op_unsupported_by_kernel" for _u, w in blocked):
            _hit = {"kind": "op_unsupported_by_kernel",
                    "why": "the nfsd of this kernel does not take that op "
                           "(supported=false in nfs4_ops.json - the decoder is "
                           "nfsd4_decode_notsupp). It is a feature that is not in the default profile, and "
                           "sending it ends in a single NFS4ERR_NOTSUPP - it is not a limit "
                           "of the harness language",
                    "evidence": [f"op: {u}" for u, _w in blocked]}
            OFFPROF.record(off_dir, r["cand_id"], r, _hit, "s2")
            off.append({"cand_id": r["cand_id"], "kind": _hit["kind"],
                        "class": h.get("class")})
            continue
        if blocked:
            _procs = [{"proc": u, "why": w, "detail": SKIP_WHY[w]} for u, w in blocked]
            _kinds = sorted({w for _u, w in blocked})
            skipped.append({"cand_id": r["cand_id"], "class": h.get("class"),
                            "procs": _procs, "kinds": _kinds})
        (dst / f"{r['cand_id']}.md").write_text(prompt(r, T, R))
    made = sorted(p.name for p in dst.glob("*.md"))
    sk = dst / "skipped.jsonl"
    sk.write_text("".join(json.dumps(s, ensure_ascii=False) + "\n" for s in skipped))
    pk_dir = pathlib.Path(os.environ.get("PARKED") or (dst.parent.parent / "parked"))
    pk_dir.mkdir(parents=True, exist_ok=True)
    pk = pk_dir / "parked.jsonl"
    pk.write_text("".join(json.dumps(s, ensure_ascii=False) + "\n" for s in parked))
    if parked:
        import collections as _c
        _pw = _c.Counter(s["why"] for s in parked)
        print(f"-> {pk}  held back {len(parked)} {dict(_pw)}")
        for s in parked:
            print(f"    {s['cand_id']}  {s['why']}  kernels {s['kernels_needed']}  "
                  f"({s['class']})")
    else:
        print(f"-> {pk}  held back 0")
    if off:
        import collections as _c2
        print(f"-> {off_dir}  outside the target profile {len(off)} "
              f"{dict(_c2.Counter(o['kind'] for o in off))} - no harness is "
              f"made (it is not a failure)")
        for o in off:
            print(f"    {o['cand_id']}  {o['kind']}  ({o['class']})")
    print(f"-> {dst}  {len(made)} prompts / {len(rows)} inputs")
    for m in made:
        print(f"    {m}")
    print(f"-> {sk}  dropped {len(skipped)}")
    tally = {}
    for s in skipped:
        for k in s["kinds"]:
            tally[k] = tally.get(k, 0) + 1
    for k in sorted(tally):
        print(f"    {k:18s} {tally[k]} - {SKIP_WHY[k]}")
    for s in skipped:
        print(f"    {s['cand_id']}: "
              + ", ".join(f"{p['proc']}({p['why']})" for p in s["procs"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
