#!/usr/bin/env python3
"""**The response assertion oracle - a machine judges.** There is no LLM judge.










The specification (S2 gives it. The `oracle` of `schemas/gen.json`):

    {kind: "assert", step: <the step number>, field: <the response field path>,
     predicate: <a comparison>, spec: <the basis>, control: {args|slots, why}}

`predicate` is **an expression a machine computes**. Natural language does not go in it.

    Grammar:  <expr> <comparison> <expr>   comparisons: == != < <= > >=
           <expr> in [<expr>, <expr>]        both ends included
           <expr> := <term> (('+'|'-') <term>)*
           <term> := a number | 'a string' | <ref> | len(<ref>) | count(<ref>)
           <ref> := (resp|req|status|ops|undecoded|sent_bytes)(.<name>|[<number>])*

    Examples:  len(resp.resok.data) <= req.count          the response size <= the request limit
           status == 'NFS3ERR_INVAL'                  the status == a particular error code
           resp.resok.count in [0, req.count]         the response value is within the requested range
           count(resp.resok.reply.entries) <= req.count

The verdict (it looks at **every repeat** of the step):

    satisfied    the expression is true in every observation
    violated     it is false in at least one (the place is written down)
    unjudged     the expression cannot be computed - that step is not in the transcript, the field is missing,
                 the run is not ok, or the path was not driven

`satisfied` and `violated` go only as far as "the assertion broke". **Whether it is a vulnerability is for a person to say.**
"""
import argparse
import copy
import json
import pathlib
import re
import sys

ROOTS = ("resp", "req", "status", "ops", "undecoded", "sent_bytes", "recv_bytes",
         "probe", "slab")
OBS_FIELDS = ("recv_bytes", "undecoded", "status")
CMP = ("==", "!=", "<=", ">=", "<", ">")
TOK = re.compile(
    r"""\s*(?:
        (?P<num>0x[0-9a-fA-F]+|\d+)
      | (?P<str>'[^']*'|"[^"]*")
      | (?P<fn>len|count)\s*\(
      | (?P<ref>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|\[[A-Za-z0-9_]+\])*)
      | (?P<cmp><=|>=|==|!=|<|>)
      | (?P<op>[-+])
      | (?P<lb>\[) | (?P<rb>\]) | (?P<rp>\)) | (?P<comma>,)
    )""", re.X)


class Bad(Exception):
    pass


def lex(s):
    out, i = [], 0
    while i < len(s):
        if s[i].isspace():
            i += 1
            continue
        m = TOK.match(s, i)
        if not m or m.end() == i:
            raise Bad(f"unreadable character {s[i]!r} (at {i}) - do not put natural language in an expression")
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
        i = m.end()
    return out


class P:

    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self, kind=None, val=None):
        k, v = self.peek()
        if k is None:
            raise Bad("the expression ends in the middle")
        if kind and k != kind:
            raise Bad(f"{v!r} is where a {kind} should be")
        if val and v != val:
            raise Bad(f"{v!r} is where {val!r} should be")
        self.i += 1
        return v

    def term(self):
        k, v = self.peek()
        if k == "num":
            self.take()
            return ("num", int(v, 16) if v.lower().startswith("0x") else int(v))
        if k == "str":
            self.take()
            return ("str", v[1:-1])
        if k == "fn":
            self.take()
            r = self.expr()
            self.take("rp")
            return ("len" if v == "len" else "count", r)
        if k == "ref":
            self.take()
            root = v.split(".")[0].split("[")[0]
            if root not in ROOTS:
                raise Bad(f"unknown reference root {root!r} - the ones that can be used are "
                          f"{'·'.join(ROOTS)}")
            return ("ref", v)
        raise Bad(f"{v!r} is where a term should be")

    def expr(self):
        node = self.term()
        while self.peek()[0] == "op":
            op = self.take("op")
            node = ("arith", op, node, self.term())
        return node

    def top(self):
        left = self.expr()
        k, v = self.peek()
        if k == "ref" and v.lower() == "in":
            self.take()
            self.take("lb")
            lo = self.expr()
            self.take("comma")
            hi = self.expr()
            self.take("rb")
            node = ("in", left, lo, hi)
        elif k == "cmp":
            node = ("cmp", self.take("cmp"), left, self.expr())
        else:
            raise Bad("there is no comparison - one of `==`, `<=` or `in [a, b]` has to be there")
        if self.i != len(self.t):
            raise Bad(f"there is something left after the expression: {self.t[self.i:]}")
        return node


def parse(predicate):
    if not isinstance(predicate, str) or not predicate.strip():
        raise Bad("predicate is empty")
    return P(lex(predicate)).top()


MISS = object()


def _walk(node, parts):
    for p in parts:
        if p.startswith("["):
            k = int(p[1:-1])
            if not isinstance(node, list) or not (0 <= k < len(node)):
                return MISS
            node = node[k]
        else:
            if not isinstance(node, dict) or p not in node:
                return MISS
            node = node[p]
    return node


def _split(path):
    out = []
    for seg in path.split("."):
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)((?:\[[A-Za-z0-9_]+\])*)$", seg)
        if not m:
            raise Bad(f"the reference cannot be read: {path!r}")
        out.append(m.group(1))
        for b in re.findall(r"\[([A-Za-z0-9_]+)\]", m.group(2)):
            if not b.isdigit():
                raise Bad(f"`[{b}]` is not a number - the op name could not be turned into "
                          f"a number (that step has no such op)")
            out.append(f"[{b}]")
    return out


def _search(node, parts, depth=6):
    if depth < 0:
        return MISS, None
    got = _walk(node, parts)
    if got is not MISS:
        return got, None
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, (dict, list)):
                got, at = _search(v, parts, depth - 1)
                if got is not MISS:
                    return got, (k if at is None else f"{k}.{at}")
    elif isinstance(node, list) and node:
        got, at = _search(node[0], parts, depth - 1)
        if got is not MISS:
            return got, ("[0]" if at is None else f"[0].{at}")
    return MISS, None


class Ctx:

    def __init__(self, obs):
        self.o = obs or {}
        self.notes = []

    def ref(self, path):
        parts = _split(path)
        root, rest = parts[0], parts[1:]
        if root in ("status", "undecoded", "sent_bytes", "recv_bytes"):
            if rest:
                raise Bad(f"{root} has no sub-field")
            if root not in self.o:
                raise Bad(f"this observation of the transcript has no {root}")
            return self.o[root]
        if root in ("probe", "slab"):
            raise Bad(f"`{root}.` is a reference of the state-observing (probe) oracle - a response "
                      f"assertion only looks at the responses in the transcript")
        rem = path.split(".", 1)[1] if "." in path else ""
        if root == "ops":
            base = self.o.get("ops")
        elif root == "resp":
            base = self.o.get("res")
            if rest and rest[0] == "ops":
                base, rest = self.o.get("ops"), rest[1:]
                self.notes.append(f"read {path} from the transcript's ops (per-op status)")
        else:
            base = self.o.get("req")
            if rem and isinstance(base, dict) and rem in base:
                return base[rem]
        if root == "resp" and len(rest) == 1 and rest[0] in OBS_FIELDS:
            if not isinstance(base, dict) or rest[0] not in base:
                if rest[0] not in self.o:
                    raise Bad(f"this observation of the transcript has no {rest[0]}")
                self.notes.append(f"read {path} from the transcript's observation field {rest[0]}")
                return self.o[rest[0]]
        if base is None:
            raise Bad(f"the transcript has no {root} - the runner did not keep that step's "
                      f"{'response' if root != 'req' else 'request'}")
        got, at = _search(base, rest) if rest else (base, None)
        if got is MISS and root == "req" and self.o.get("req_wire") is not None:
            got, at = _search(self.o["req_wire"], rest)
            if got is not MISS:
                self.notes.append(f"found {path} in the wire form of the request")
                return got
        if got is MISS:
            raise Bad(f"{path} is not in the transcript (the fields there are: "
                      f"{sorted(base)[:12] if isinstance(base, dict) else type(base).__name__})")
        if at:
            self.notes.append(f"found {path} at {root}.{at} (a union arm)")
        return got


def _num(v, what):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        raise Bad(f"{what} is a string ({v[:24]!r}) - it cannot be used in a numeric comparison. "
                  f"Take its length with len(), or compare strings with ==")
    raise Bad(f"{what} cannot be read as a number ({type(v).__name__})")


def _len(v, what):
    if isinstance(v, str):
        s = v.strip()
        if re.fullmatch(r"(?:[0-9a-fA-F]{2})*", s):
            return len(s) // 2
        return len(s)
    if isinstance(v, (list, tuple)):
        return len(v)
    if isinstance(v, dict):
        return len(v)
    raise Bad(f"len({what}) cannot be counted ({type(v).__name__})")


def ev(node, ctx):
    k = node[0]
    if k == "num" or k == "str":
        return node[1]
    if k == "ref":
        return ctx.ref(node[1])
    if k in ("len", "count"):
        return _len(ev(node[1], ctx), "that field")
    if k == "arith":
        a = _num(ev(node[2], ctx), "the left side")
        b = _num(ev(node[3], ctx), "the right side")
        return a + b if node[1] == "+" else a - b
    raise Bad(f"an expression that cannot be computed {k}")


def hold(node, ctx):
    if node[0] == "in":
        v = _num(ev(node[1], ctx), "the left side")
        lo = _num(ev(node[2], ctx), "the bottom of the range")
        hi = _num(ev(node[3], ctx), "the top of the range")
        return (lo <= v <= hi), v, [lo, hi]
    _, op, l, r = node
    a, b = ev(l, ctx), ev(r, ctx)
    if op in ("==", "!="):
        same = (str(a) == str(b)) if isinstance(a, str) or isinstance(b, str) else a == b
        return (same if op == "==" else not same), a, b
    a, b = _num(a, "the left side"), _num(b, "the right side")
    return ({"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]), a, b


NEED = ("step", "field", "predicate", "spec", "control")


def field_ref(fld):
    m = re.fullmatch(r"\s*(?:len|count)\s*\(\s*(.+?)\s*\)\s*", str(fld or ""))
    return (m.group(1) if m else str(fld or "")).strip()


_OPREF = re.compile(r"ops\[([A-Za-z_][A-Za-z0-9_]*)\]")


def _idx_of(name, ops):
    want = str(name or "").strip().upper()
    want = want[3:] if want.startswith("OP_") else want
    for i, o in enumerate(ops):
        got = str(o or "").strip().upper()
        got = got[3:] if got.startswith("OP_") else got
        if got == want:
            return i
    return None


def name_to_index(spec, ops, control_ops=None):
    done = {}

    def mk(lst):
        def rep(m):
            i = _idx_of(m.group(1), lst)
            if i is None:
                return m.group(0)
            done[m.group(1)] = i
            return f"ops[{i}]"
        return rep

    for k in ("field", "predicate"):
        if spec.get(k):
            spec[k] = _OPREF.sub(mk(ops), str(spec[k]))
    c = spec.get("control") or {}
    if c.get("args"):
        rep = mk(control_ops if control_ops is not None else ops)
        c["args"] = {_OPREF.sub(rep, str(k)): v
                     for k, v in ctl_map(c, "args", "path").items()}
    return done


def specs_of(harness):
    return [o for o in (harness.get("oracle") or [])
            if (o.get("kind") or "") == "assert"]


def check_spec(harness):
    bad, nsteps = [], len(harness.get("steps") or [])
    for k, o in enumerate(specs_of(harness)):
        w = f"oracle[{k}]"
        for f in NEED:
            if o.get(f) in (None, "", {}, []):
                bad.append(f"{w}: `{f}` is missing - "
                           + ("an assert with no basis (an RFC clause or the intent of the kernel code) "
                              "is not accepted" if f == "spec" else
                              "an assert with no control request is not accepted"
                              if f == "control" else
                              "the specification falls short"))
        if bad and any(w in b for b in bad):
            continue
        if not isinstance(o["step"], int) or not (0 <= o["step"] < nsteps):
            bad.append(f"{w}: step {o['step']!r} is outside the steps range (0-{nsteps - 1})")
        try:
            parse(o["predicate"])
        except Bad as e:
            bad.append(f"{w}: the predicate cannot be computed - {e}")
        for _t, _w in ((o["field"], "field"), (o["predicate"], "predicate")):
            if "resp.sent_bytes" in str(_t):
                bad.append(f"{w}: the `resp.sent_bytes` of {_w} means the wrong thing - "
                           f"`sent_bytes` is the size of **the request we sent**. "
                           f"The size of the response is **`recv_bytes`**")
        fld = field_ref(o["field"])
        if fld.split(".")[0].split("[")[0] not in ROOTS:
            bad.append(f"{w}: the root of field is not one of {ROOTS}: {fld!r}")
        elif fld not in str(o["predicate"]):
            bad.append(f"{w}: field {fld!r} is not used in the predicate - "
                       f"if the field judged and the field written down differ, the report cannot be read")
        _steps = harness.get("steps") or []

        def _nops(i):
            return len((_steps[i] or {}).get("ops") or []) \
                if isinstance(i, int) and 0 <= i < len(_steps) else 0

        _st0 = (_steps[o["step"]] or {}) if isinstance(o["step"], int) \
            and 0 <= o["step"] < len(_steps) else {}
        _names = [(x or {}).get("op") for x in (_st0.get("ops") or [])]
        for _t, _wt in ((o["field"], "field"), (o["predicate"], "predicate"),
                        (" ".join((o["control"] or {}).get("args") or {}),
                         "control.args")):
            for _nm in _OPREF.findall(str(_t or "")):
                bad.append(f"{w}: the `ops[{_nm}]` of {_wt} - that step has no such op "
                           f"(the ones it has: {_names})")
        _n = _nops(o["step"])
        if _n:
            for _txt, _what in ((o["field"], "field"), (o["predicate"], "predicate")):
                for _j in re.findall(r"ops\[(\d+)\]", str(_txt)):
                    if int(_j) >= _n:
                        bad.append(f"{w}: the `ops[{_j}]` of {_what} is outside that step's op "
                                   f"count {_n} (what can be used is "
                                   f"ops[0..{_n - 1}], and that step's ops are "
                                   f"{[ (x or {}).get('op') for x in (_steps[o['step']] or {}).get('ops') or [] ]})")
        c = o["control"]
        if isinstance(c, dict):
            _ci = c.get("step", o["step"])
            _cn = _nops(_ci)
            if _cn:
                for _k in (c.get("args") or {}):
                    _m = re.match(r"ops\[(\d+)\]", str(_k))
                    if _m and int(_m.group(1)) >= _cn:
                        bad.append(f"{w}: the `{_k}` of control.args is outside the op count "
                                   f"{_cn} of steps[{_ci}]")
        if not isinstance(c, dict) or not ((c.get("args") or {}) or (c.get("slots") or {})):
            bad.append(f"{w}: control has no `args` or `slots` - a control is "
                       f"**the control request with only the trigger value changed to a normal one**")
        elif not (c.get("why") or "").strip():
            bad.append(f"{w}: control.why is missing - why is that value a normal one")
        else:
            ci = c.get("step", o["step"])
            if not isinstance(ci, int) or not (0 <= ci < nsteps):
                bad.append(f"{w}: control.step {ci!r} is outside the steps range")
    return bad


def obs_of(run, step):
    out = []
    for s in (run.get("steps") or []):
        if s.get("i") == step:
            out += (s.get("obs") or [])
    return out


def judge_one(spec, run):
    rec = {"step": spec.get("step"), "field": spec.get("field"),
           "predicate": spec.get("predicate"), "spec": spec.get("spec"),
           "control": spec.get("control"), "verdict": "unjudged",
           "n_obs": 0, "n_violated": 0, "violations": [], "notes": [], "why": ""}
    if run.get("run") != "ok":
        rec["why"] = f"the run is not ok ({run.get('run')}) - it cannot be told from the response"
        return rec
    if run.get("drove_path") is False and run.get("s3_gate") != "pass":
        rec["why"] = ("drove_path is false in the transcript - it cannot be told from "
                      f"response of a run that did not step on the path (first step that disagreed "
                      f"{run.get('first_mismatch')})")
        return rec
    if run.get("drove_path") is False:
        rec["notes"].append("the S3 order+line gate passed; the S4 response mismatch is recorded but does not discard oracle evidence")
    try:
        node = parse(spec["predicate"])
    except (Bad, KeyError) as e:
        rec["why"] = f"the predicate cannot be computed - {e}"
        return rec
    obs = obs_of(run, spec.get("step"))
    if not obs:
        rec["why"] = f"the transcript has no observation of step {spec.get('step')}"
        return rec
    rec["n_obs"] = len(obs)
    seen_field = []
    for o in obs:
        ctx = Ctx(o)
        try:
            ok, lhs, rhs = hold(node, ctx)
        except Bad as e:
            rec["why"] = f"observation iter={o.get('iter')}: {e}"
            rec["notes"] += ctx.notes
            return rec
        rec["notes"] += [n for n in ctx.notes if n not in rec["notes"]]
        try:
            seen_field.append(ctx.ref(field_ref(spec.get("field"))))
        except Bad:
            pass
        if not ok:
            rec["n_violated"] += 1
            if len(rec["violations"]) < 8:
                rec["violations"].append({"iter": o.get("iter"), "lhs": lhs,
                                          "rhs": rhs, "status": o.get("status")})
    rec["field_observed"] = seen_field[:8]
    rec["verdict"] = "violated" if rec["n_violated"] else "satisfied"
    rec["why"] = (f"the expression is false in {rec['n_violated']} of the {rec['n_obs']} observations"
                  if rec["n_violated"] else
                  f"the expression is true in all {rec['n_obs']} observations")
    return rec


def judge(harness, run):
    rs = [judge_one(s, run) for s in specs_of(harness)]
    vs = [r["verdict"] for r in rs]
    roll = ("violated" if "violated" in vs else
            "satisfied" if vs and all(v == "satisfied" for v in vs) else "unjudged")
    return {"cand_id": harness.get("cand_id"), "verdict": roll,
            "drove_path": run.get("drove_path"), "oracles": rs}


def combine(trig, ctrl):
    if trig.get("verdict") != "violated":
        if trig.get("verdict") == "satisfied" and (ctrl or {}).get("verdict") == "violated":
            return {"verdict": "inverted_suspected",
                    "why": "the trigger satisfies it and **the control violated it** - it looks like the "
                           "expression was written as the **defect condition** rather than the expectation. "
                           "It is not counted as a report (the expression has to be fixed and told again)"}
        return {"verdict": trig.get("verdict") or "unjudged",
                "why": "the assertion did not break under the trigger"}
    if ctrl is None:
        return {"verdict": "unjudged",
                "why": "the control could not be run - a violation alone is not a verdict"}
    if trig.get("kind") == "probe":
        import probe_oracle
        problem = probe_oracle.pair_observation_problem(trig, ctrl)
        if problem:
            return {"verdict": "unjudged", "why": problem}
    cv = ctrl.get("verdict")
    if cv == "satisfied":
        return {"verdict": "reported",
                "why": "it violated under the trigger and satisfied under the control - the input is what changed it"}
    if cv == "violated":
        return {"verdict": "control_contradicts",
                "why": "it violated under the control too - this input is not the cause. It is not counted "
                       "as a report"}
    return {"verdict": "unjudged",
            "why": f"the control could not be told ({cv}) - "
                   + str((ctrl.get("oracles") or [{}])[0].get("why") or "")[:160]}


def like(cur, v):
    if isinstance(cur, (list, dict)) and isinstance(v, str):
        try:
            parsed = json.loads(v)
        except ValueError:
            return v
        return parsed if isinstance(parsed, type(cur)) else v
    if isinstance(cur, bool):
        return v if isinstance(v, bool) else str(v).strip().lower() in ("true", "1")
    if isinstance(cur, int) and isinstance(v, str):
        try:
            return int(v.strip(), 0)
        except ValueError:
            return v
    if isinstance(cur, float) and isinstance(v, str):
        try:
            return float(v.strip())
        except ValueError:
            return v
    if isinstance(cur, str) and isinstance(v, (int, float)):
        return str(v)
    return v


CONTROL_KINDS = ("assert", "probe", "sanitizer", "leak", "log")


def ctl_map(c, key, namekey):
    v = (c or {}).get(key)
    if isinstance(v, list):
        return {str((x or {}).get(namekey)): (x or {}).get("value")
                for x in v if isinstance(x, dict) and x.get(namekey)}
    return dict(v or {})


def controls_of(harness):
    out = []
    for o in (harness.get("oracle") or []):
        if (o.get("kind") or "") not in CONTROL_KINDS:
            continue
        c = o.get("control") or {}
        if not c or not (ctl_map(c, "args", "path")
                         or ctl_map(c, "slots", "name")
                         or c.get("repeat") is not None):
            continue
        out.append(o)
    return out


def control_absent(harness):
    out = []
    for o in (harness.get("oracle") or []):
        c = o.get("control") or {}
        if c.get("cannot") and not (ctl_map(c, "args", "path")
                                    or ctl_map(c, "slots", "name")):
            out.append({"kind": o.get("kind"), "why": str(c.get("cannot"))[:300]})
    return out


def control_seed(harness, sd):
    nv = copy.deepcopy(sd)
    what = []
    for o in controls_of(harness):
        c = o.get("control") or {}
        i = int(c.get("step", o.get("step") or 0))
        for p, v in ctl_map(c, "args", "path").items():
            blk = nv.setdefault("steps", [])
            while len(blk) <= i:
                blk.append({"args": {}})
            cur = (blk[i].get("args") or {}).get(p)
            nvv = like(cur, v)
            blk[i].setdefault("args", {})[p] = nvv
            what.append(f"steps[{i}].{p} = {nvv!r} (a normal value"
                        + (f", originally {cur!r}" if cur is not None else ", a field that was not in the seed")
                        + ")")
        for k, v in ctl_map(c, "slots", "name").items():
            cur = (nv.get("slots") or {}).get(k)
            nv.setdefault("slots", {})[k] = like(cur, v)
            what.append(f"slots.{k} = {v!r} (a normal value, originally {cur!r})")
    nv["_control"] = {"what": what,
                      "why": [((o.get("control") or {}).get("why") or "")
                              for o in controls_of(harness)]}
    return nv, what


def control_harness(harness):
    out = copy.deepcopy(harness)
    what = []
    for o in controls_of(harness):
        c = o.get("control") or {}
        if c.get("repeat") is None:
            continue
        i = int(c.get("step", o.get("step") or 0))
        st = out.get("steps") or []
        if not (0 <= i < len(st)):
            continue
        cur = int(st[i].get("repeat") or 1)
        st[i]["repeat"] = int(c["repeat"])
        what.append(f"steps[{i}].repeat = {int(c['repeat'])} (a normal value, originally {cur})")
    return (out if what else None), what


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", metavar="HARNESS",
                    help="whether the assert specification can be judged by a machine (0 pass · 1 refused)")
    ap.add_argument("--has", metavar="HARNESS",
                    help="whether there is an assert oracle (0 yes · 1 no)")
    ap.add_argument("--has-control", metavar="HARNESS",
                    help="whether there is an oracle with a control (assert, probe)")
    ap.add_argument("--judge", nargs=2, metavar=("HARNESS", "RUN"),
                    help="judge the transcript. 0 violated · 1 satisfied · 3 cannot be told")
    ap.add_argument("--control-seed", nargs=3,
                    metavar=("HARNESS", "SEED", "OUT"),
                    help="use the control seed (only the trigger value at a normal one)")
    ap.add_argument("--control-harness", nargs=2, metavar=("HARNESS", "OUT"),
                    help=" use the harness of the repeat control (0 used · 1 none)")
    ap.add_argument("--combine", nargs=2, metavar=("TRIG", "CTRL"),
                    help="merge the trigger and control verdict files and stamp the final verdict")
    a = ap.parse_args(argv[1:])

    def L(p):
        return json.loads(sys.stdin.read() if p == "-"
                          else pathlib.Path(p).read_text(errors="replace"))

    if a.control_harness:
        h2, what = control_harness(L(a.control_harness[0]))
        if h2 is None:
            return 1
        pathlib.Path(a.control_harness[1]).write_text(
            json.dumps(h2, ensure_ascii=False, indent=1) + "\n")
        print("  " + " · ".join(what))
        return 0
    if a.has:
        return 0 if specs_of(L(a.has)) else 1
    if a.has_control:
        return 0 if controls_of(L(a.has_control)) else 1
    if a.check:
        bad = check_spec(L(a.check))
        for b in bad:
            print(f"  refused: {b}")
        return 1 if bad else 0
    if a.judge:
        h, r = L(a.judge[0]), L(a.judge[1])
        out = judge(h, r)
        print(json.dumps(out, ensure_ascii=False))
        return {"violated": 0, "satisfied": 1}.get(out["verdict"], 3)
    if a.control_seed:
        h, sd = L(a.control_seed[0]), L(a.control_seed[1])
        if not controls_of(h):
            print("there is no assert oracle - there is nothing to make a control for", file=sys.stderr)
            return 1
        nv, what = control_seed(h, sd)
        hwhat = control_harness(h)[1]
        pathlib.Path(a.control_seed[2]).write_text(
            json.dumps(nv, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        for w in (what + hwhat):
            print(f"  control: {w}")
        return 0 if (what or hwhat) else 1
    if a.combine:
        t = L(a.combine[0])
        c = None if a.combine[1] in ("-", "none", "") else L(a.combine[1])
        out = combine(t, c)
        print(json.dumps(out, ensure_ascii=False))
        return 0 if out["verdict"] == "reported" else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
