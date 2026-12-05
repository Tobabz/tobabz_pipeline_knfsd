#!/usr/bin/env python3
"""**The state observation (probe) and leak oracles - a machine judges.**

The expression grammar is the same as `assert_oracle`. What differs is **where the value is read from**.

probe - it is read through the server guest's tracefs `kprobe_events`. No new tool goes in:
  · `kprobe:<function>` / `kretprobe:<function>` / `tracepoint:<subsys>:<name>`
  · the values to read are `read: [{name, expr}]`, where `expr` is
      `$retval`            the return value of a kretprobe
      `arg0` ... `arg5`      the argument itself on a kprobe (x86-64 SysV: %di %si %dx %cx %r8 %r9).
                            A kretprobe may read only `$retval`; its argument registers are not reliable.
      `arg0-><struct>.<field>` a struct field - **the offset is taken from the build output by a machine**
                           (`pahole`). It is not written by hand. BTF is not in this kernel
                           (`/sys/kernel/btf/vmlinux` is missing - measured)
      `+0x10(%di):u32`     a tracefs expression as it is (the escape hatch. It is recorded as given)
  · a reference in the expression starts with `probe.`
      probe.n              the number of hits
      probe.first.<name>   the value of the first hit   <- "**before** the work"
      probe.last.<name>    the value of the last hit <- "**after** the work"
      probe.delta.<name>   last - first
      probe.distinct.<name> the number of distinct values
      probe.values.<name>  the list of values (counted with len() or count())
    For example: `probe.first.so_count == probe.last.so_count`
          `probe.distinct.ret == 2`   (if lookups of different inputs return the same object it is 1)
  · `slab:<cache name>` reads `/proc/slabinfo` **before and after the run** instead of a probe
      slab.before · slab.after · slab.delta
    For example: `slab.delta <= 0`  (after N repeats that slab's object count must not grow)

leak - it reads `/sys/kernel/debug/kmemleak` (the KASAN kernel has `DEBUG_KMEMLEAK=y` and
  `AUTO_SCAN=y`, and **VERBOSE is off so it does not appear in dmesg** - measured in the .config).
  Per pair: `clear` -> the trigger -> `scan` **twice** -> look at the backtraces of the objects left.
  Linux 7.4 already scans suspects twice inside each manual scan, so scan1 is a timing diagnostic and scan2 is the
  verdict. It is a report **when it appears in scan2 and the stack goes through the target function**. A backtrace
  that was in the baseline (before the trigger) is background. The rest is only recorded.

`satisfied`, `violated`, `unjudged` and the control rule are as elsewhere - it is a report only when it
violates under the trigger and **satisfies under the control**. **Whether it is a vulnerability is for a person to say.**
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import assert_oracle as AO

ROOT = HERE.parent.parent
PREP = pathlib.Path(os.environ.get("PREP", ROOT / "0_Pipeline_Preparation"))

ARGREG = ("%di", "%si", "%dx", "%cx", "%r8", "%r9")
ATTACH = re.compile(r"^(kprobe|kretprobe|tracepoint|slab):(.+)$")
NEED = ("attach", "read", "predicate", "when", "spec", "control")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,30}$")
FIELD = re.compile(r"^arg([0-5])->([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_.]*)"
                   r"(?::(u8|u16|u32|u64|s32|s64|x64|x32))?$")
RAW_OK = re.compile(r"^[-+%$][A-Za-z0-9_+()%$:.x]*$")


def specs_of(harness, kind="probe"):
    return [o for o in (harness.get("oracle") or [])
            if (o.get("kind") or "") == kind]


def _objs(kernel):
    b = PREP / "work" / "build" / kernel
    out = []
    for d in ("fs/nfsd", "fs/lockd", "net/sunrpc", "fs/nfs_common", "fs"):
        out += sorted(str(p) for p in (b / d).glob("*.o")) if (b / d).is_dir() else []
    if (b / "vmlinux").is_file():
        out.append(str(b / "vmlinux"))
    return out


def _cache_path(kernel):
    return PREP / "work" / f"offsets.{kernel}.json"


def build_id(kernel="kasan"):
    b = PREP / "work" / "build" / kernel
    v = b / "vmlinux"
    if v.is_file():
        try:
            r = subprocess.run(["readelf", "-n", str(v)], capture_output=True,
                               text=True, timeout=120)
            m = re.search(r"Build ID:\s*([0-9a-f]+)", r.stdout)
            if m:
                return f"buildid:{m.group(1)}"
        except (OSError, subprocess.TimeoutExpired):
            pass
        st = v.stat()
        return f"vmlinux:{st.st_size}:{int(st.st_mtime)}"
    z = b / "arch/x86/boot/bzImage"
    if z.is_file():
        st = z.stat()
        return f"bzImage:{st.st_size}:{int(st.st_mtime)}"
    return "none"


def _load_cache(kernel):
    cp, bid = _cache_path(kernel), build_id(kernel)
    cache = {}
    if cp.is_file():
        try:
            cache = json.loads(cp.read_text())
        except ValueError:
            cache = {}
    if cache.get("_build") != bid:
        if cache:
            n = len([k for k in cache if not k.startswith("_")])
            sys.stderr.write(f"throwing away the offset and symbol cache - the build changed "
                             f"({cache.get('_build')} -> {bid}, {n} entries thrown away)\n")
        cache = {"_build": bid}
    return cache


def _save_cache(kernel, cache):
    cache["_build"] = build_id(kernel)
    cp = _cache_path(kernel)
    cp.parent.mkdir(parents=True, exist_ok=True)
    cp.write_text(json.dumps(cache, ensure_ascii=False, indent=1))


def field_offset(struct, field, kernel="kasan"):
    cache = _load_cache(kernel)
    key = f"{struct}.{field}"
    if key in cache:
        v = cache[key]
        return (v.get("off"), v.get("size")) if v.get("off") is not None \
            else (None, v.get("why"))
    objs = _objs(kernel)
    if not objs:
        return None, f"there is no build tree: {PREP / 'work/build' / kernel}"
    want = field.split(".")
    off_total, size, why = 0, None, f"{struct} was not found in any object"
    cur_struct = struct
    for depth, nm in enumerate(want):
        got = None
        for o in objs:
            try:
                r = subprocess.run(["pahole", "-C", cur_struct, "--hex", o],
                                   capture_output=True, text=True, timeout=120)
            except (OSError, subprocess.TimeoutExpired) as e:
                why = f"could not run pahole: {e}"
                continue
            if r.returncode != 0 or "struct" not in r.stdout:
                continue
            got = _parse_pahole(r.stdout, nm)
            if got:
                break
            why = (f"`{cur_struct}` has no field `{nm}` "
                   f"(the fields it has: {', '.join(_fields(r.stdout)[:10])})")
            got = None
            break
        if not got:
            cache[key] = {"off": None, "why": why}
            _save_cache(kernel, cache)
            return None, why
        off_total += got["off"]
        size = got["size"]
        cur_struct = got.get("type") or cur_struct
    cache[key] = {"off": off_total, "size": size}
    _save_cache(kernel, cache)
    return off_total, size


_PH = re.compile(r"^\s*(?P<type>.+?)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
                 r"(?:\[[0-9]*\])?;\s*/\*\s*(?P<off>0x[0-9a-f]+|\d+)\s+"
                 r"(?P<size>0x[0-9a-f]+|\d+)\s*\*/")


def _parse_pahole(text, name):
    for l in text.splitlines():
        m = _PH.match(l)
        if m and m.group("name") == name:
            ty = m.group("type").strip()
            st = None
            mt = re.match(r"^struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", ty)
            if mt:
                st = mt.group(1)
            return {"off": int(m.group("off"), 0), "size": int(m.group("size"), 0),
                    "ctype": ty, "type": st}
    return None


def _fields(text):
    return [m.group("name") for m in (_PH.match(l) for l in text.splitlines()) if m]


_SZ = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}


def fetch_expr(expr, kernel="kasan"):
    e = str(expr or "").strip()
    if e == "$retval":
        return e, "the return value"
    m = re.fullmatch(r"arg([0-5])", e)
    if m:
        return f"{ARGREG[int(m.group(1))]}:x64", f"{m.group(0)} (the argument itself)"
    m = FIELD.match(e)
    if m:
        n, st, fld, ty = int(m.group(1)), m.group(2), m.group(3), m.group(4)
        off, size = field_offset(st, fld, kernel)
        if off is None:
            return None, f"could not take the offset - {size}"
        ty = ty or _SZ.get(size, "u64")
        return (f"+{hex(off)}({ARGREG[n]}):{ty}",
                f"arg{n}->{st}.{fld} = +{hex(off)} ({size} bytes, {ty})")
    if RAW_OK.match(e):
        return e, "a tracefs expression as it is"
    return None, (f"unreadable expr {e!r} - only `$retval` · `arg0` · "
                  f"`arg0-><struct>.<field>` · a tracefs expression work")


def _symfiles(kernel):
    b = PREP / "work" / "build" / kernel
    out = []
    for pat in ("fs/nfsd/nfsd.ko", "fs/lockd/lockd.ko", "net/sunrpc/sunrpc.ko",
                "fs/nfs_common/*.ko"):
        out += [str(q) for q in b.glob(pat)]
    if (b / "vmlinux").is_file():
        out.append(str(b / "vmlinux"))
    return out


def symbol_probeable(fn, kernel="kasan"):
    cache = _load_cache(kernel)
    key = f"sym:{fn}"
    if key in cache:
        v = cache[key]
        return bool(v.get("ok")), v.get("where") or v.get("why")
    files = _symfiles(kernel)
    if not files:
        return True, "the symbol table was not found, so it was not checked"
    ok, where = False, ""
    for f in files:
        try:
            r = subprocess.run(["nm", "--defined-only", f],
                               capture_output=True, text=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as e:
            where = f"could not run nm: {e}"
            continue
        for l in r.stdout.splitlines():
            p = l.split()
            if len(p) >= 3 and p[2] == fn and p[1] in "tTwW":
                ok, where = True, pathlib.Path(f).name
                break
        if ok:
            break
    cache[key] = {"ok": ok, "where": where if ok else None,
                  "why": None if ok else
                  (f"`{fn}` is not in the build's symbol table - it is static and was inlined. "
                   f"A kprobe cannot be attached, so pick **a caller whose symbol survives** or "
                   f"use a tracepoint")}
    _save_cache(kernel, cache)
    return ok, cache[key]["where"] or cache[key]["why"]


def slab_caches(kernel="kasan"):
    p = PREP / "evidence" / f"slabcaches.{kernel}.txt"
    if not p.is_file():
        return []
    return [l.split()[0] for l in p.read_text().splitlines()
            if l.strip() and not l.startswith("#")]


def nfs_slab_caches(kernel="kasan"):
    pre = ("nfs", "nfsd", "nfs4", "nlm", "rpc", "svc", "lockd")
    return [c for c in slab_caches(kernel) if c.startswith(pre)]


def check_spec(harness, kernel="kasan"):
    bad, nsteps = [], len(harness.get("steps") or [])
    for k, o in enumerate(specs_of(harness)):
        w = f"oracle[{k}](probe)"
        _need = [f for f in NEED
                 if not (f == "read"
                         and str(o.get("attach") or "").startswith("slab:"))]
        miss = [f for f in _need if o.get(f) in (None, "", {}, [])]
        if miss:
            bad.append(f"{w}: {miss} is missing - "
                       + ("a probe with no basis is not accepted" if "spec" in miss else
                          "a probe with no control is not accepted" if "control" in miss else
                          "the specification falls short"))
            continue
        m = ATTACH.match(str(o["attach"]).strip())
        if not m:
            bad.append(f"{w}: attach is not one of `kprobe:<function>` · `kretprobe:<function>` · "
                       f"`tracepoint:<subsys>:<name>` · `slab:<cache>`"
                       f": {o['attach']!r}")
            continue
        how, what = m.group(1), m.group(2).strip()
        if not isinstance(o["when"], int) or not (0 <= o["when"] < nsteps):
            bad.append(f"{w}: when {o['when']!r} is outside the steps range (0-{nsteps - 1})")
        if how in ("kprobe", "kretprobe"):
            ok, why = symbol_probeable(what.split(":")[-1], kernel)
            if not ok:
                bad.append(f"{w}: {why}")
        if how == "slab":
            known = slab_caches(kernel)
            if known and what not in known:
                near = [c for c in nfs_slab_caches(kernel)
                        if any(t and t in c for t in re.split(r"[_\W]+", what))]
                bad.append(f"{w}: the slab cache `{what}` is not in the lab's /proc/slabinfo "
                           f"(the measured list: "
                           f"`0_Pipeline_Preparation/evidence/slabcaches.{kernel}"
                           f".txt`). Close names: {near[:8] or nfs_slab_caches(kernel)[:8]}")
            if "slab." not in str(o["predicate"]):
                bad.append(f"{w}: it is a slab observation but the expression does not use `slab.`")
        else:
            rd = o["read"]
            if not isinstance(rd, list) or not rd:
                bad.append(f"{w}: read is empty - there is nothing to say what to read")
                continue
            if any(not isinstance(r, dict) for r in rd):
                bad.append(w + ": an entry of read has to be a {name, expr} pair - with only a name there is no telling what to read")
                continue
            for j, r in enumerate(rd):
                nm = str((r or {}).get("name") or "")
                if not NAME.match(nm):
                    bad.append(f"{w}: read[{j}].name {nm!r} may only be letters, digits and underscores")
                ex, why = fetch_expr((r or {}).get("expr"), kernel)
                if ex is None:
                    bad.append(f"{w}: read[{j}] — {why}")
                elif ex == "$retval" and how != "kretprobe":
                    bad.append(f"{w}: `$retval` is only read on a kretprobe "
                               f"(attach is {how})")
                elif how == "kretprobe" and ex != "$retval":
                    bad.append(f"{w}: a kretprobe may only read `$retval`; function arguments "
                               "are no longer reliable at return time (use a kprobe for arguments)")
            names = [str((r or {}).get("name") or "") for r in rd]
            used = set(re.findall(r"probe\.(?:first|last|delta|distinct|values)"
                                  r"\.([A-Za-z_][A-Za-z0-9_]*)",
                                  str(o["predicate"])))
            unknown = sorted(used - set(names))
            if unknown:
                bad.append(f"{w}: the expression looks at a name that is not read: {unknown} "
                           f"(what is read is {names})")
            if not used and "probe.n" not in str(o["predicate"]):
                bad.append(f"{w}: the expression does not use `probe.` at all - "
                           f"there is no telling what is observed to judge it")
        try:
            AO.parse(o["predicate"])
        except AO.Bad as e:
            bad.append(f"{w}: the predicate cannot be computed - {e}")
        c = o["control"]
        if not isinstance(c, dict) or not ((c.get("args") or {}) or (c.get("slots") or {})):
            bad.append(f"{w}: control has no `args` or `slots` - a control is "
                       f"**the control request with only the trigger value changed to a normal one**")
        elif not str(c.get("why") or "").strip():
            bad.append(f"{w}: control.why is missing")
    return bad


def arm_lines(harness, kernel="kasan"):
    lines, notes, slabs = [], [], []
    for k, o in enumerate(specs_of(harness)):
        m = ATTACH.match(str(o.get("attach") or "").strip())
        if not m:
            continue
        how, what = m.group(1), m.group(2).strip()
        if how == "slab":
            slabs.append(what)
            notes.append(f"reads the object count of the slab cache `{what}` before and after the run")
            continue
        if how == "tracepoint":
            notes.append(f"tracepoint `{what}` - it turns an event on rather than a kprobe")
            lines.append(f"#tracepoint:{what}")
            continue
        pre = "r" if how == "kretprobe" else "p"
        parts = []
        for r in (o.get("read") or []):
            ex, why = fetch_expr(r.get("expr"), kernel)
            if ex is None:
                continue
            parts.append(f"{r['name']}={ex}")
            notes.append(f"{r['name']} = {why}")
        lines.append(f"{pre}:bt_{k} {what} " + " ".join(parts))
    return lines, notes, slabs


TRACE = re.compile(r":\s*(?P<probe>bt_\d+):\s*\((?P<site>[^)]*)\)\s*(?P<kv>.*)$")
KV = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(0x[0-9a-fA-F]+|-?\d+|\S+)")


def parse_trace(text):
    out = {}
    for l in (text or "").splitlines():
        if l.startswith("#"):
            continue
        m = TRACE.search(l)
        if not m:
            continue
        row = {}
        for k, v in KV.findall(m.group("kv")):
            try:
                row[k] = int(v, 16) if v.lower().startswith("0x") else int(v)
            except ValueError:
                row[k] = v
        out.setdefault(m.group("probe"), []).append(row)
    return out


def parse_slabinfo(text, names):
    out = {}
    for l in (text or "").splitlines():
        p = l.split()
        if len(p) > 2 and p[0] in names:
            try:
                out[p[0]] = int(p[1])
            except ValueError:
                pass
    return out


class Ctx:

    def __init__(self, data):
        self.d = data or {}
        self.notes = []

    def ref(self, path):
        parts = AO._split(path)
        node = self.d
        for p in parts:
            if p.startswith("["):
                i = int(p[1:-1])
                if not isinstance(node, list) or not (0 <= i < len(node)):
                    raise AO.Bad(f"{path} is not in the observation")
                node = node[i]
            else:
                if not isinstance(node, dict) or p not in node:
                    raise AO.Bad(f"{path} is not in the observation (what is there: "
                                 f"{sorted(node)[:10] if isinstance(node, dict) else node})")
                node = node[p]
        return node


def summarise(rows):
    out = {"n": len(rows), "first": {}, "last": {}, "delta": {},
           "distinct": {}, "values": {}}
    names = sorted({k for r in rows for k in r})
    for nm in names:
        vals = [r[nm] for r in rows if nm in r]
        out["values"][nm] = vals
        if not vals:
            continue
        out["first"][nm], out["last"][nm] = vals[0], vals[-1]
        if all(isinstance(v, int) for v in (vals[0], vals[-1])):
            out["delta"][nm] = vals[-1] - vals[0]
        out["distinct"][nm] = len({str(v) for v in vals})
    return out


USED_FIELD = re.compile(
    r"probe\.(?:first|last|delta|distinct|values)\.([A-Za-z_][A-Za-z0-9_]*)")


def pair_observation_problem(trigger, control):
    if ((trigger.get("drove_path") is False and trigger.get("s3_gate") != "pass")
            or (control.get("drove_path") is False and control.get("s3_gate") != "pass")):
        return "the trigger or control did not drive the declared path"
    ctrl = {o.get("i"): o for o in (control.get("oracles") or [])}
    for tr in trigger.get("oracles") or []:
        if tr.get("verdict") != "violated":
            continue
        co = ctrl.get(tr.get("i")) or {}
        names = sorted(set(USED_FIELD.findall(str(tr.get("predicate") or ""))))
        for name in names:
            values = []
            present = True
            for row in (tr, co):
                got = (((row.get("observed") or {}).get("probe") or {})
                       .get("values", {}).get(name))
                if not got:
                    present = False
                else:
                    values.extend(got)
            if not present:
                return (f"probe field `{name}` was not read in every trigger/control run; "
                        "the expression is indeterminate")
            if len({json.dumps(v, sort_keys=True) for v in values}) <= 1:
                return (f"probe field `{name}` was constant in every trigger/control observation "
                        f"({values[0]!r}); the expression is indeterminate")
    return ""


def judge(harness, obs, run=None):
    rs = []
    for k, o in enumerate(specs_of(harness)):
        rec = {"i": k, "attach": o.get("attach"), "predicate": o.get("predicate"),
               "when": o.get("when"), "spec": o.get("spec"),
               "control": o.get("control"), "verdict": "unjudged", "why": "",
               "observed": None, "notes": []}
        if run is not None and run.get("run") != "ok":
            rec["why"] = f"the run is not ok ({run.get('run')})"
            rs.append(rec)
            continue
        if (run is not None and run.get("drove_path") is False
                and run.get("s3_gate") != "pass"):
            rec["why"] = ("drove_path is false in the transcript - it cannot be told from "
                          "the observation of a run that did not drive the path")
            rs.append(rec)
            continue
        m = ATTACH.match(str(o.get("attach") or "").strip())
        how, what = (m.group(1), m.group(2)) if m else ("", "")
        data = {}
        if how == "slab":
            b = (obs.get("slab_before") or {}).get(what)
            a = (obs.get("slab_after") or {}).get(what)
            if b is None or a is None:
                rec["why"] = f"could not find the slab cache `{what}` in /proc/slabinfo"
                rs.append(rec)
                continue
            data["slab"] = {"before": b, "after": a, "delta": a - b}
        else:
            rows = (obs.get("probes") or {}).get(f"bt_{k}") or []
            if not rows:
                rec["why"] = (f"there are 0 observations - `{o.get('attach')}` did not hit "
                              f"once (it did not go through that function, or it did not "
                              f"attach)")
                rec["observed"] = {"n": 0}
                rs.append(rec)
                continue
            data["probe"] = summarise(rows)
        rec["observed"] = data
        try:
            node = AO.parse(o["predicate"])
            ctx = Ctx(data)
            ok, lhs, rhs = AO.hold(node, ctx)
        except AO.Bad as e:
            rec["why"] = f"the expression cannot be computed - {e}"
            rs.append(rec)
            continue
        rec["lhs"], rec["rhs"] = lhs, rhs
        rec["verdict"] = "satisfied" if ok else "violated"
        rec["why"] = (f"the expression is true ({lhs} / {rhs})" if ok
                      else f"the expression is false - left {lhs} · right {rhs}")
        rs.append(rec)
    vs = [r["verdict"] for r in rs]
    roll = ("violated" if "violated" in vs else
            "satisfied" if vs and all(v == "satisfied" for v in vs) else "unjudged")
    return {"cand_id": harness.get("cand_id"), "kind": "probe", "verdict": roll,
            "drove_path": None if run is None else run.get("drove_path"),
            "s3_gate": None if run is None else run.get("s3_gate"),
            "oracles": rs}


OBJ = re.compile(r"^unreferenced object (0x[0-9a-f]+) \(size (\d+)\):")
CRC = re.compile(r"^\s*backtrace \(crc ([0-9a-f]+)\):")
FRAME = re.compile(r"^\s*(?:\[<[^>]*>\]\s*)?([A-Za-z_][A-Za-z0-9_.]*)\+0x")


def parse_kmemleak(text):
    out, cur = [], None
    for l in (text or "").splitlines():
        m = OBJ.match(l)
        if m:
            if cur:
                out.append(cur)
            cur = {"addr": m.group(1), "size": int(m.group(2)), "crc": None,
                   "frames": []}
            continue
        if cur is None:
            continue
        m = CRC.match(l)
        if m:
            cur["crc"] = m.group(1)
            continue
        m = FRAME.match(l)
        if m:
            cur["frames"].append(m.group(1))
    if cur:
        out.append(cur)
    for o in out:
        o["key"] = o["crc"] or "|".join(o["frames"][:8]) or "?"
    return out


def leak_judge(before, scan1, scan2, targets, scope=(), run=None):
    if run is not None and (run.get("run") != "ok"
                            or (run.get("drove_path") is False
                                and run.get("s3_gate") != "pass")):
        return {"kind": "leak", "verdict": "unjudged",
                "s3_gate": None if run is None else run.get("s3_gate"),
                "why": (f"the run is {run.get('run')} and drove the path="
                        f"{run.get('drove_path')} - the leak cannot be told "
                        f"(first step that disagreed {run.get('first_mismatch')})"),
                "reports": [], "kept": [], "background": [],
                "counts": {"scan1": None, "scan2": None, "baseline": None,
                           "reported": 0, "kept": 0, "background": 0}}
    b = {o["key"] for o in parse_kmemleak(before)}
    s1 = {o["key"]: o for o in parse_kmemleak(scan1)}
    s2 = {o["key"]: o for o in parse_kmemleak(scan2)}
    tset, sset = set(targets or ()), set(scope or ())
    rep, kept, bg = [], [], []
    for k, o in {**s1, **s2}.items():
        rec = {"key": k, "size": o["size"], "frames": o["frames"][:12],
               "in_both": k in s1 and k in s2, "baseline": k in b}
        hit = [f for f in o["frames"] if f in tset]
        rec["target_hit"] = hit
        rec["scope_hit"] = [f for f in o["frames"] if f in sset][:6]
        if k in b:
            rec["why"] = "this backtrace was in the baseline (before the trigger) too - it is background"
            bg.append(rec)
        elif k not in s2:
            rec["why"] = ("it is not in the final scan - it was transient or the reference is not "
                          "dropped yet. It is only recorded")
            kept.append(rec)
        elif hit:
            rec["why"] = (f"it is in the final scan and the stack goes through the target function {hit}")
            rep.append(rec)
        else:
            rec["why"] = ("it is in the final scan but the stack has no target function - "
                          "it is only recorded (a person looks at it)")
            kept.append(rec)
    verdict = "violated" if rep else ("satisfied" if not kept else "unjudged")
    return {"kind": "leak", "verdict": verdict,
            "s3_gate": None if run is None else run.get("s3_gate"),
            "why": (f"{len(rep)} leaked objects go through the target function" if rep else
                    (f"{len(kept)} objects left but not the target - it is not told"
                     if kept else "no object is left")),
            "reports": rep, "kept": kept, "background": bg,
            "counts": {"scan1": len(s1), "scan2": len(s2), "baseline": len(b),
                       "reported": len(rep), "kept": len(kept),
                       "background": len(bg)}}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", default=os.environ.get("KERNEL", "kasan"))
    ap.add_argument("--has", metavar="HARNESS", help="whether there is a probe oracle (0 yes)")
    ap.add_argument("--has-leak", metavar="HARNESS", help="whether there is a leak oracle (0 yes)")
    ap.add_argument("--check", metavar="HARNESS", help="check the specification (0 pass · 1 refused)")
    ap.add_argument("--arm", metavar="HARNESS",
                    help="print the lines to write into kprobe_events (a `#tracepoint:` is an event)")
    ap.add_argument("--slabs", metavar="HARNESS", help="print only the slab cache names to read")
    ap.add_argument("--judge", nargs=2, metavar=("HARNESS", "OBS"),
                    help="judge the observation JSON. 0 violated · 1 satisfied · 3 cannot be told")
    ap.add_argument("--parse-trace", metavar="FILE", help="the trace as JSON")
    ap.add_argument("--leak", nargs=4, metavar=("HARNESS", "BEFORE", "SCAN1", "SCAN2"),
                    help="the kmemleak verdict. 0 violated (a report) · 1 none · 3 cannot be told")
    ap.add_argument("--run", metavar="RUN_JSON",
                    help="the transcript of that run - it looks at `run` and `drove_path` and "
                         "does not judge a run that did not drive the path")
    ap.add_argument("--offset", nargs=2, metavar=("STRUCT", "FIELD"),
                    help="just take the offsets (pahole)")
    ap.add_argument("--build-id", action="store_true",
                    help="print that build's identifier and the state of the cache")
    a = ap.parse_args(argv[1:])

    def L(p):
        return json.loads(sys.stdin.read() if p == "-"
                          else pathlib.Path(p).read_text(errors="replace"))

    def T(p):
        return sys.stdin.read() if p == "-" else \
            pathlib.Path(p).read_text(errors="replace")

    if a.build_id:
        cp = _cache_path(a.kernel)
        old = {}
        if cp.is_file():
            try:
                old = json.loads(cp.read_text())
            except ValueError:
                old = {}
        print(json.dumps({"kernel": a.kernel, "build": build_id(a.kernel),
                          "cache_build": old.get("_build"),
                          "cached": len([k for k in old if not k.startswith("_")]),
                          "stale": old.get("_build") != build_id(a.kernel)},
                         ensure_ascii=False))
        return 0
    if a.has:
        return 0 if specs_of(L(a.has)) else 1
    if a.has_leak:
        return 0 if specs_of(L(a.has_leak), "leak") else 1
    if a.offset:
        off, size = field_offset(a.offset[0], a.offset[1], a.kernel)
        print(json.dumps({"struct": a.offset[0], "field": a.offset[1],
                          "offset": off if off is None else hex(off),
                          "size": size}, ensure_ascii=False))
        return 0 if off is not None else 1
    if a.check:
        bad = check_spec(L(a.check), a.kernel)
        for b in bad:
            print(f"  refused: {b}")
        return 1 if bad else 0
    if a.arm:
        lines, notes, _slabs = arm_lines(L(a.arm), a.kernel)
        for n in notes:
            print(f"# {n}", file=sys.stderr)
        for l in lines:
            print(l)
        return 0
    if a.slabs:
        _l, _n, slabs = arm_lines(L(a.slabs), a.kernel)
        for s in slabs:
            print(s)
        return 0 if slabs else 1
    if a.judge:
        h, obs = L(a.judge[0]), L(a.judge[1])
        if isinstance(obs.get("trace"), str):
            obs["probes"] = parse_trace(obs["trace"])
        out = judge(h, obs, obs.get("run"))
        print(json.dumps(out, ensure_ascii=False))
        return {"violated": 0, "satisfied": 1}.get(out["verdict"], 3)
    if a.parse_trace:
        print(json.dumps(parse_trace(T(a.parse_trace)), ensure_ascii=False, indent=1))
        return 0
    if a.leak:
        h = L(a.leak[0])
        tg = [t.get("fn") for t in (h.get("reach_targets") or []) if t.get("fn")]
        trigger = ((h.get("trigger_point") or {}).get("function")
                   or (h.get("target") or {}).get("function"))
        if trigger and trigger not in tg:
            tg.append(trigger)
        sc = []
        p = PREP / "surface.jsonl"
        if p.is_file():
            sc = [json.loads(l)["fn"] for l in p.read_text().splitlines() if l.strip()]
        rn = None
        if a.run and pathlib.Path(a.run).is_file():
            try:
                rn = json.loads(pathlib.Path(a.run).read_text())
            except ValueError:
                rn = None
        out = leak_judge(T(a.leak[1]), T(a.leak[2]), T(a.leak[3]), tg, sc, rn)
        print(json.dumps(out, ensure_ascii=False))
        return {"violated": 0, "satisfied": 1}.get(out["verdict"], 3)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
