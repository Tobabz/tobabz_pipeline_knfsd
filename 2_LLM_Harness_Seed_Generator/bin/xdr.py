#!/usr/bin/env python3
import json
import pathlib
import struct

_BUILTIN = {
    "int": (4, True), "long": (4, True),
    "unsigned_int": (4, False), "unsigned": (4, False), "unsigned_long": (4, False),
    "bool": (4, False), "enum": (4, False),
    "hyper": (8, True), "int64": (8, True),
    "unsigned_hyper": (8, False),
    "void": (0, False),
}

PROG_ALIAS = {
    "nlm1": ("NLM_PROG", 1),
    "nlm3": ("NLM_PROG", 3),
    "nlm4": ("NLM4_PROG", 4),
    "nfs3": ("NFS_PROGRAM", 3),
    "nfsacl": ("NFS_ACL_PROGRAM", 3),
    "nfsacl3": ("NFS_ACL_PROGRAM", 3),
    "nfs4": ("NFS4_PROGRAM", 4),
    "nfs4.0": ("NFS4_PROGRAM", 4),
    "nfs4.1": ("NFS4_PROGRAM", 4),
    "nfs4.2": ("NFS4_PROGRAM", 4),
    "nfs4-cb": ("NFS4_CALLBACK", 1),
    "mount": ("MOUNT_PROGRAM", 3),
    "mount3": ("MOUNT_PROGRAM", 3),
    "mount1": ("MOUNTPROG", 1),
}

SHARED_VERSION = {("NLM_PROG", 1): "3"}

SHARED_VERSION_WHY = {
    ("NLM_PROG", 1): "fs/lockd/svcproc.c:1435 — nlmsvc_version1 and nlmsvc_version3 "
                     "share nlmsvc_procedures; v1 is truncated to vs_nproc = 17",
}

PROC_CEILING = {("NLM_PROG", 1): 16}

CEILING_WHY = {
    ("NLM_PROG", 1): "fs/lockd/svcproc.c:1435 - NLMv1 is cut off at vs_nproc=17",
}


class XdrError(Exception):
    pass


class RawXdr(bytes):
    pass


def _uint32(value, where):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise XdrError(f"{where}: a 32-bit integer is needed ({value!r})")
    try:
        number = int(value, 0) if isinstance(value, str) else value
    except ValueError:
        raise XdrError(f"{where}: a 32-bit integer is needed ({value!r})")
    if not 0 <= number <= 0xffffffff:
        raise XdrError(f"{where}: {number} does not fit in 32 bits")
    return number


def _length_override(value, where):
    if not isinstance(value, dict) or "declared_length" not in value:
        return value, None
    extra = set(value) - {"data", "declared_length"}
    if "data" not in value or extra:
        raise XdrError(
            f"{where}: a length override needs only data and declared_length")
    return value["data"], _uint32(value["declared_length"], where)

def _strip(d):
    if not isinstance(d, dict):
        return d
    return {k: v for k, v in d.items() if k != "_from"}


def _pad(b):
    return b + b"\0" * ((4 - len(b) % 4) % 4)


def _as_bytes(v):
    if isinstance(v, bytes):
        return v
    if isinstance(v, bytearray):
        return bytes(v)
    if isinstance(v, str):
        return v.encode()
    raise XdrError(f"not a byte string: {type(v).__name__}")


class Tables:
    MERGED = ("constants", "enums", "typedefs", "structs", "unions", "programs")

    def __init__(self, *paths):
        self.constants, self.enums, self.typedefs = {}, {}, {}
        self.structs, self.unions, self.programs = {}, {}, {}
        self.ops = {}
        self.sources = []
        clash = []
        for p in paths:
            d = json.loads(pathlib.Path(p).read_text())
            known = set(d) & (set(self.MERGED) | {"ops", "sources", "program"})
            if not known:
                raise XdrError(f"{p}: not a table shape it knows (keys {sorted(d)[:6]})")
            self.sources += d.get("sources", [])
            for k in self.MERGED:
                cur = getattr(self, k)
                for name, defn in (d.get(k) or {}).items():
                    old = cur.get(name)
                    if old is None:
                        cur[name] = defn
                        continue
                    if k == "programs":
                        if old.get("number") != defn.get("number"):
                            clash.append(f"program {name}: number {old.get('number')} vs "
                                         f"{defn.get('number')}")
                            continue
                        for vn, vb in defn.get("versions", {}).items():
                            ov = old["versions"].get(vn)
                            if ov is not None and ov != vb:
                                clash.append(f"program {name} v{vn}: "
                                             f"{old.get('_from')} vs {defn.get('_from')}")
                            else:
                                old["versions"][vn] = vb
                        continue
                    if _strip(old) != _strip(defn):
                        clash.append(f"{k} {name}: {old.get('_from')} vs "
                                     f"{defn.get('_from')}")
                    cur[name] = defn
            if "ops" in d:
                self.ops.update(d["ops"])
        if clash:
            raise XdrError("two tables hold different definitions under the same name - the wire format "
                           "disagrees:\n  " + "\n  ".join(clash[:20]))

    def op(self, name):
        o = self.ops.get(name)
        if o is None:
            if str(name).startswith("OP_CB_"):
                raise XdrError(
                    f"{name} is a callback op the **server sends to the client** "
                    f"(nfs_cb_opnum4) - this table has only the ops the server receives, and a harness "
                    f"cannot send a CB op. Make that callback come and then **receive it** with `listen` and "
                    f"`await_callback` action steps (the nfs4-cb connection)")
            raise XdrError(f"unknown NFSv4 op: {name!r} (of {len(self.ops)})")
        return o

    def op_supported(self, name):
        o = self.op(name)
        if not o["supported"]:
            raise XdrError(
                f"{name} is not received by this server (decoder {o['decoder']}, "
                f"fs/nfsd/nfs4xdr.c nfsd4_dec_ops[]). Sending it gives NOTSUPP")
        return True

    def op_first_allowed(self, name):
        return "ALLOWED_AS_FIRST_OP" in self.op(name)["flags"]

    def op_needs_fh(self, name):
        return "ALLOWED_WITHOUT_FH" not in self.op(name)["flags"]

    def shared_note(self, prog_name):
        if prog_name not in PROG_ALIAS:
            return None
        return SHARED_VERSION_WHY.get(PROG_ALIAS[prog_name])

    def _vblock(self, prog_name):
        if prog_name not in PROG_ALIAS:
            raise XdrError(f"unknown program name: {prog_name!r} "
                           f"(the ones it knows: {sorted(PROG_ALIAS)})")
        tname, vers = PROG_ALIAS[prog_name]
        p = self.programs.get(tname)
        if p is None:
            raise XdrError(f"the table has no program {tname} - more tables have to be loaded")
        vblock = p["versions"].get(str(vers))
        if vblock is None:
            share = SHARED_VERSION.get((tname, vers))
            if share is not None:
                vblock = p["versions"].get(share)
        if vblock is None:
            raise XdrError(
                f"{prog_name}: {tname} has no version {vers} block "
                f"(the ones there are {sorted(p['versions'])}). Another version is not substituted - "
                f"a procedure number can differ from version to version")
        return tname, vers, p, vblock

    @staticmethod
    def _prefix(names):
        names = list(names)
        if len(names) < 2:
            return ""
        pre = names[0]
        for n in names[1:]:
            while not n.startswith(pre):
                pre = pre[:-1]
                if not pre:
                    return ""
        cut = pre.rfind("_")
        return pre[:cut + 1] if cut >= 0 else ""

    def _resolve_proc(self, vblock, proc_name):
        procs = vblock["procs"]
        if proc_name in procs:
            return proc_name
        pre = self._prefix(procs)
        if pre + proc_name in procs:
            return pre + proc_name
        for key in (lambda s: s.split("_", 1)[-1], lambda s: s.rsplit("_", 1)[-1]):
            want = key(proc_name)
            if not want:
                continue
            hit = [n for n in procs if key(n) == want]
            if len(hit) == 1:
                return hit[0]
        return None

    def proc(self, prog_name, proc_name):
        tname, vers, p, vblock = self._vblock(prog_name)
        hit = self._resolve_proc(vblock, proc_name)
        if hit is None:
            raise XdrError(f"{prog_name} has no procedure {proc_name!r} "
                           f"(of {len(vblock['procs'])}, not with the prefix "
                           f"{self._prefix(vblock['procs'])!r} either, nor matching on "
                           f"what follows the last underscore)")
        proc_name = hit
        pr = vblock["procs"][proc_name]
        ceil = PROC_CEILING.get((tname, vers))
        if ceil is not None and pr["number"] > ceil:
            raise XdrError(
                f"{prog_name} goes up to procedure number {ceil} "
                f"({proc_name}={pr['number']}, {CEILING_WHY[(tname, vers)]}). "
                f"a higher version has to be used")
        return p["number"], vers, pr["number"], pr["arg"], pr["res"]

    def result_status(self, prog_name, proc_name):
        _p, _v, _n, _a, res = self.proc(prog_name, proc_name)
        if not res:
            return None
        kind, d = self.resolve(res)
        if kind == "union":
            disc = d["discriminant"]
            if disc.get("type"):
                k2, d2 = self.resolve(disc["type"])
                if k2 == "enum":
                    return d2["values"]
            return None
        for l in self.leaves(res):
            if l.get("domain"):
                return l["domain"]
            disc = (l.get("discriminant") or {}).get("type")
            if disc:
                k2, d2 = self.resolve(disc)
                if k2 == "enum":
                    return d2["values"]
        return None

    def canon_proc(self, prog_name, proc_name):
        _t, _v, _p, vblock = self._vblock(prog_name)
        hit = self._resolve_proc(vblock, proc_name)
        if hit is None:
            raise XdrError(f"{prog_name} has no procedure {proc_name!r}")
        return hit

    def procs(self, prog_name):
        tname, vers, _p, vblock = self._vblock(prog_name)
        ceil = PROC_CEILING.get((tname, vers))
        return {n: d["number"] for n, d in vblock["procs"].items()
                if ceil is None or d["number"] <= ceil}

    def resolve(self, name):
        if name in _BUILTIN:
            return "builtin", _BUILTIN[name]
        if name in self.enums:
            return "enum", self.enums[name]
        if name in self.structs:
            return "struct", self.structs[name]
        if name in self.unions:
            return "union", self.unions[name]
        if name in self.typedefs:
            t = self.typedefs[name]
            if t["kind"] == "basic":
                return self.resolve(t["type"])
            return t["kind"], t
        raise XdrError(f"unknown type: {name!r}")

    def field(self, path):
        parts = path.split(".")
        cur, item = parts[0], None
        for seg in parts[1:]:
            kind, d = self.resolve(cur)
            if kind != "struct":
                raise XdrError(f"{cur} is not a struct ({kind}) - the path {path!r}")
            hit = next((f for f in d["fields"] if f["name"] == seg), None)
            if hit is None:
                raise XdrError(f"{cur} has no field {seg!r} "
                               f"(the ones there are: {[f['name'] for f in d['fields']]})")
            item, cur = hit, hit.get("type")
        if item is None:
            raise XdrError(f"the path does not point at a field: {path!r}")
        out = dict(item)
        if item.get("type"):
            kind, d = self.resolve(item["type"])
            out["resolved"] = kind
            if kind == "enum":
                out["domain"] = d["values"]
        return out

    def leaves(self, type_name, prefix=""):
        if type_name in (None, "void"):
            return []
        kind, d = self.resolve(type_name)
        if kind != "struct":
            if kind == "builtin":
                spec = {"kind": "builtin", "type": type_name,
                        "bytes": d[0], "signed": d[1]}
            elif kind == "enum":
                spec = {"kind": "enum", "type": type_name, "domain": d["values"]}
            else:
                spec = {k: v for k, v in d.items() if k != "_from"}
                spec["kind"] = d.get("kind", kind)
            spec["path"] = prefix
            return [spec]
        out = []
        for f in d["fields"]:
            p = f"{prefix}.{f['name']}" if prefix else f["name"]
            if f["kind"] == "basic":
                sub = self.leaves(f["type"], p)
                out += sub
            else:
                spec = dict(f)
                spec["path"] = p
                out.append(spec)
        return out

    def op_leaves(self, type_name, prefix="", sel=None):
        if type_name in (None, "void"):
            return []
        kind, d = self.resolve(type_name)
        if kind == "struct":
            out = []
            for f in d["fields"]:
                pth = f"{prefix}.{f['name']}" if prefix else f["name"]
                out += self._op_leaf(f, pth, sel)
            return out
        return self._op_leaf({"name": prefix.split(".")[-1] or type_name,
                              "kind": "basic", "type": type_name}, prefix, sel)

    def _case_hit(self, disc, c, want):
        if want is None:
            return False
        if want in (c.get("values") or []):
            return True
        n = self._disc_int(disc, want)
        return n is not None and n in (c.get("values_int") or [])

    def _op_leaf(self, f, path, sel):
        if f.get("kind") != "basic":
            spec = {k: v for k, v in f.items() if k != "_from"}
            spec["path"] = path
            return [spec]
        kind, d = self.resolve(f["type"])
        if kind == "struct":
            return self.op_leaves(f["type"], path, sel)
        if kind == "union":
            disc = d["discriminant"]
            dpath = f"{path}.{disc['name']}" if path else disc["name"]
            out = self._op_leaf(dict(disc, kind=disc.get("kind", "basic")),
                                dpath, sel)
            want = sel(dpath) if sel else None
            cases = list(d.get("cases") or [])
            hit = [c for c in cases if self._case_hit(disc, c, want)]
            if want is not None and not hit and d.get("default"):
                hit = [{"arm": d["default"]}]
            for c in (hit if want is not None else cases):
                arm = c.get("arm")
                if not arm or arm.get("kind") == "void":
                    continue
                out += self._op_leaf(arm, f"{path}.{arm['name']}" if path
                                     else arm["name"], sel)
            return out
        if kind == "builtin":
            spec = {"kind": "builtin", "type": f["type"],
                    "bytes": d[0], "signed": d[1]}
        elif kind == "enum":
            spec = {"kind": "enum", "type": f["type"], "domain": d["values"]}
        else:
            spec = {k: v for k, v in d.items() if k != "_from"}
            spec["kind"] = d.get("kind", kind)
        spec["path"] = path
        return [spec]

    def op_arg_type(self, op):
        _k, u = self.resolve("nfs_argop4")
        for c in u.get("cases") or []:
            arm = c.get("arm")
            if arm and op in (c.get("values") or []):
                return arm.get("name"), arm.get("type")
        raise XdrError(f"nfs_argop4 has no {op!r} arm")

    def arg_paths(self, prog_name, proc_name, flat=None):
        _p, _v, _n, arg, _r = self.proc(prog_name, proc_name)
        if arg == "CREATE3args":
            sel = (lambda path: flat.get(path)) if flat is not None else None
            return {s["path"]: s for s in self.op_leaves(arg, sel=sel)}
        return {s["path"]: s for s in self.leaves(arg)}

    def build_args(self, prog_name, proc_name, flat):
        _p, _v, _n, arg, _r = self.proc(prog_name, proc_name)
        nested = {}
        for path, val in flat.items():
            cur = nested
            parts = path.split(".")
            for seg in parts[:-1]:
                cur = cur.setdefault(seg, {})
            cur[parts[-1]] = val
        return arg, nested

    def _disc_int(self, disc, dv):
        if isinstance(dv, bool):
            return 1 if dv else 0
        if isinstance(dv, int):
            return dv
        ty = disc.get("type")
        if ty == "bool" and isinstance(dv, str):
            v = dv.strip().lower()
            return 1 if v in ("true", "1", "yes") else (
                0 if v in ("false", "0", "no") else None)
        if ty:
            try:
                kind, d = self.resolve(ty)
            except XdrError:
                return None
            if kind == "enum":
                return d["values"].get(dv)
        return None

    def encode(self, type_name, value):
        return self._encode_at(type_name, value, type_name)

    def _encode_at(self, type_name, value, where):
        if isinstance(value, RawXdr):
            return bytes(value)
        if type_name in (None, "void"):
            return b""
        kind, d = self.resolve(type_name)
        return self._enc_kind(kind, d, value, where)

    def _enc_kind(self, kind, d, value, where):
        if kind == "builtin":
            size, signed = d
            if size == 0:
                return b""
            if isinstance(value, bool):
                value = 1 if value else 0
            if not isinstance(value, int):
                raise XdrError(f"{where}: an integer is needed ({value!r})")
            fmt = {4: ">i" if signed else ">I", 8: ">q" if signed else ">Q"}[size]
            try:
                return struct.pack(fmt, value)
            except struct.error as e:
                raise XdrError(f"{where}: {value} does not fit in {size} bytes ({e})")
        if kind == "enum":
            vals = d["values"]
            if isinstance(value, str):
                if value in vals:
                    value = vals[value]
                else:
                    value = _uint32(value, where)
            else:
                value = _uint32(value, where)
            return struct.pack(">I", value)
        if kind == "struct":
            if not isinstance(value, dict):
                raise XdrError(
                    f"{where}: a struct is needed (got {type(value).__name__})")
            out = b""
            for f in d["fields"]:
                if f["name"] not in value:
                    raise XdrError(f"{where}: the field {f['name']!r} is missing "
                                   f"(needed: {[x['name'] for x in d['fields']]})")
                out += self._enc_field(f, value[f["name"]], f"{where}.{f['name']}")
            extra = set(value) - {f["name"] for f in d["fields"]}
            if extra:
                accepted = [f["name"] for f in d["fields"]]
                raise XdrError(
                    f"{where}: fields that are not in the table {sorted(extra)} "
                    f"(the fields this struct accepts are: {accepted})")
            return out
        if kind == "union":
            if not isinstance(value, dict):
                raise XdrError(
                    f"{where}: a union is needed (got {type(value).__name__})")
            disc = d["discriminant"]
            if disc["name"] not in value:
                raise XdrError(f"{where}: the discriminator {disc['name']!r} is missing")
            dv = value[disc["name"]]
            out = self._enc_field(disc, dv, f"{where}.{disc['name']}")
            num = self._disc_int(disc, dv)
            arm = None
            for c in d["cases"]:
                if num is not None and num in (c.get("values_int") or []):
                    arm = c["arm"]
                    break
                if dv in c["values"]:
                    arm = c["arm"]
                    break
            if arm is None:
                arm = d["default"]
            if arm is None or arm["kind"] == "void":
                return out
            if arm["name"] not in value:
                raise XdrError(f"{where}: case {dv!r} needs {arm['name']!r}")
            return out + self._enc_field(arm, value[arm["name"]],
                                         f"{where}.{arm['name']}")
        return self._enc_field(dict(d, name=where), value, where)

    def _enc_field(self, f, value, where):
        k = f["kind"]
        if k == "basic":
            return self._encode_at(f["type"], value, where)
        if k in ("string", "varopaque"):
            value, declared = _length_override(value, where)
            b = _as_bytes(value)
            mx = f.get("max")
            if isinstance(mx, int) and mx and len(b) > mx:
                raise XdrError(f"{where}: {len(b)} bytes is over the maximum of {mx}")
            return struct.pack(">I", len(b) if declared is None else declared) + _pad(b)
        if k == "fixopaque":
            b = _as_bytes(value)
            n = f.get("size")
            if isinstance(n, int) and len(b) != n:
                raise XdrError(f"{where}: it has to be exactly {n} bytes (got {len(b)})")
            return _pad(b)
        if k in ("vararray", "fixarray"):
            declared = None
            if k == "vararray":
                value, declared = _length_override(value, where)
            if not isinstance(value, (list, tuple)):
                raise XdrError(f"{where}: an array is needed")
            out = (b"" if k == "fixarray" else
                   struct.pack(">I", len(value) if declared is None else declared))
            for index, el in enumerate(value):
                out += self._encode_at(f["type"], el, f"{where}[{index}]")
            return out
        if k == "optional":
            if value is None:
                return struct.pack(">I", 0)
            return struct.pack(">I", 1) + self._encode_at(f["type"], value, where)
        if k == "void":
            return b""
        raise XdrError(f"{where}: a kind that cannot be encoded {k!r}")

    def decode(self, type_name, buf, off=0):
        if type_name in (None, "void"):
            return None, off
        kind, d = self.resolve(type_name)
        return self._dec_kind(kind, d, buf, off, type_name)

    def _dec_kind(self, kind, d, buf, off, where):
        if kind == "builtin":
            size, signed = d
            if size == 0:
                return None, off
            self._need(buf, off, size, where)
            fmt = {4: ">i" if signed else ">I", 8: ">q" if signed else ">Q"}[size]
            return struct.unpack_from(fmt, buf, off)[0], off + size
        if kind == "enum":
            self._need(buf, off, 4, where)
            v = struct.unpack_from(">I", buf, off)[0]
            rev = {n: k for k, n in d["values"].items()}
            return rev.get(v, v), off + 4
        if kind == "struct":
            out = {}
            for f in d["fields"]:
                out[f["name"]], off = self._dec_field(f, buf, off,
                                                      f"{where}.{f['name']}")
            return out, off
        if kind == "union":
            disc = d["discriminant"]
            dv, off = self._dec_field(disc, buf, off, f"{where}.{disc['name']}")
            out = {disc["name"]: dv}
            num = self._disc_int(disc, dv)
            arm = None
            for c in d["cases"]:
                if num is not None and num in (c.get("values_int") or []):
                    arm = c["arm"]
                    break
                if dv in c["values"]:
                    arm = c["arm"]
                    break
            if arm is None:
                arm = d["default"]
            if arm is not None and arm["kind"] != "void":
                out[arm["name"]], off = self._dec_field(arm, buf, off,
                                                        f"{where}.{arm['name']}")
            return out, off
        return self._dec_field(dict(d, name=where), buf, off, where)

    def _dec_field(self, f, buf, off, where):
        k = f["kind"]
        if k == "basic":
            return self.decode(f["type"], buf, off)
        if k in ("string", "varopaque"):
            self._need(buf, off, 4, where)
            n = struct.unpack_from(">I", buf, off)[0]
            off += 4
            self._need(buf, off, n, where)
            b = bytes(buf[off:off + n])
            return b, off + n + ((4 - n % 4) % 4)
        if k == "fixopaque":
            n = f["size"]
            if not isinstance(n, int):
                raise XdrError(f"{where}: the fixed length did not resolve to a constant ({n!r})")
            self._need(buf, off, n, where)
            return bytes(buf[off:off + n]), off + n + ((4 - n % 4) % 4)
        if k in ("vararray", "fixarray"):
            if k == "vararray":
                self._need(buf, off, 4, where)
                n = struct.unpack_from(">I", buf, off)[0]
                off += 4
            else:
                n = f["size"]
            out = []
            for _ in range(n):
                el, off = self.decode(f["type"], buf, off)
                out.append(el)
            return out, off
        if k == "optional":
            self._need(buf, off, 4, where)
            present = struct.unpack_from(">I", buf, off)[0]
            off += 4
            if not present:
                return None, off
            return self.decode(f["type"], buf, off)
        if k == "void":
            return None, off
        raise XdrError(f"{where}: a kind that cannot be decoded {k!r}")

    @staticmethod
    def _need(buf, off, n, where):
        if len(buf) < off + n:
            raise XdrError(f"{where}: {n} more bytes are needed but "
                           f"only {len(buf) - off} are left")


def main(argv):
    import sys
    if len(argv) < 2:
        sys.exit("usage: xdr.py TABLE.json [TABLE2.json ...] [program name]")
    paths = [a for a in argv[1:] if a.endswith(".json")]
    names = [a for a in argv[1:] if not a.endswith(".json")]
    T = Tables(*paths)
    for s in T.sources:
        print(f"  source {s['file']} {s['lines']} lines sha256:{s['sha256'][:16]}")
    print(f"  constants {len(T.constants)} · enums {len(T.enums)} · "
          f"typedefs {len(T.typedefs)} · structs {len(T.structs)} · "
          f"unions {len(T.unions)} · programs {len(T.programs)}")
    for n in (names or sorted(PROG_ALIAS)):
        if PROG_ALIAS[n][0] not in T.programs:
            continue
        ps = T.procs(n)
        print(f"  {n}: {len(ps)} procedures")
        for pn in sorted(ps, key=lambda x: ps[x]):
            _, _, num, a, r = T.proc(n, pn)
            print(f"      {num:3d}  {pn:24s} {a or 'void':20s} → {r or 'void'}")


if __name__ == "__main__":
    import sys
    main(sys.argv)
