#!/usr/bin/env python3
import hashlib
import json
import os
import pathlib
import sys

USAGE = "usage: xdr_tables.py OUT.json F.x [F2.x ...]   (the environment variables PREP, XDRGEN)"

PREP = os.environ.get(
    "PREP", str(pathlib.Path(__file__).resolve().parents[2] / "0_Pipeline_Preparation"))
XDRGEN = os.environ.get(
    "XDRGEN", str(pathlib.Path(os.environ.get("KERNEL_SRC")
                               or pathlib.Path(PREP) / "work/src/linux-7.4-rc4")
                  / "tools/net/sunrpc/xdrgen"))

BUILTIN = {
    "int": (4, True), "unsigned_int": (4, False),
    "long": (4, True), "unsigned_long": (4, False),
    "short": (4, True), "unsigned_short": (4, False),
    "bool": (4, False),
    "hyper": (8, True), "unsigned_hyper": (8, False),
    "float": (4, False), "double": (8, False), "quadruple": (16, False),
    "void": (0, False),
}


def _parser():
    if not pathlib.Path(XDRGEN, "xdr_parse.py").exists():
        sys.exit(f"xdrgen is missing: {XDRGEN}\n  set it with XDRGEN=<path>")
    sys.path.insert(0, XDRGEN)
    try:
        from xdr_parse import set_xdr_annotate, xdr_parser
    except ModuleNotFoundError as e:
        sys.exit(f"a generation-time dependency is missing: {e}\n"
                 f"  {PREP}/work/venv/bin/python -m pip install lark interegular")
    set_xdr_annotate(False)
    return xdr_parser()


def _is_tree(n):
    return hasattr(n, "data") and hasattr(n, "children")


def _ident(n):
    if n is None:
        return None
    if not _is_tree(n):
        return str(n)
    if n.data == "identifier":
        return str(n.children[0])
    for c in n.children:
        v = _ident(c)
        if v:
            return v
    return None


def _value(n):
    if n is None:
        return None
    if not _is_tree(n):
        return str(n)
    if n.data in ("value", "constant"):
        return _value(n.children[0])
    if n.data == "decimal_constant":
        return int(str(n.children[0]))
    if n.data == "hexadecimal_constant":
        return int(str(n.children[0]), 16)
    if n.data == "octal_constant":
        return int(str(n.children[0]), 8)
    if n.data == "identifier":
        return str(n.children[0])
    raise SystemExit(f"unknown value rule: {n.data}")


def _typespec(n):
    if n is None:
        return None
    if not _is_tree(n):
        return str(n)
    if n.data != "type_specifier":
        raise SystemExit(f"not a type_specifier: {n.data}")
    c = n.children[0]
    if not _is_tree(c):
        return str(c)
    if c.data == "identifier":
        return str(c.children[0])
    if c.data in ("enum_type_spec", "struct_type_spec", "union_type_spec"):
        raise SystemExit(f"an unnamed {c.data} is not handled - there is no name to put in the table")
    return c.data


def _decl(n):
    if n is None:
        return {"name": "void", "kind": "void"}
    if n.data == "void":
        return {"name": "void", "kind": "void"}
    if n.data == "fixed_length_opaque":
        return {"name": _ident(n.children[0]), "kind": "fixopaque",
                "size": _value(n.children[1])}
    if n.data == "variable_length_opaque":
        return {"name": _ident(n.children[0]), "kind": "varopaque",
                "max": _value(n.children[1]) if len(n.children) > 1 else None}
    if n.data == "string":
        return {"name": _ident(n.children[0]), "kind": "string",
                "max": _value(n.children[1]) if len(n.children) > 1 else None}
    if n.data == "fixed_length_array":
        return {"name": _ident(n.children[1]), "kind": "fixarray",
                "type": _typespec(n.children[0]), "size": _value(n.children[2])}
    if n.data == "variable_length_array":
        return {"name": _ident(n.children[1]), "kind": "vararray",
                "type": _typespec(n.children[0]),
                "max": _value(n.children[2]) if len(n.children) > 2 else None}
    if n.data == "optional_data":
        return {"name": _ident(n.children[1]), "kind": "optional",
                "type": _typespec(n.children[0])}
    if n.data == "basic":
        return {"name": _ident(n.children[1]), "kind": "basic",
                "type": _typespec(n.children[0])}
    raise SystemExit(f"unknown declaration rule: {n.data}")


def _enum_body(n):
    out = {}
    kids = list(n.children)
    for i in range(0, len(kids), 2):
        out[_ident(kids[i])] = _value(kids[i + 1])
    return out


def _struct_body(n):
    return [_decl(c) for c in n.children if _is_tree(c)]


def _union_body(n):
    disc, cases, default = None, [], None
    for c in n.children:
        if not _is_tree(c):
            continue
        if c.data == "switch_spec":
            disc = _decl(c.children[0])
        elif c.data == "case_spec":
            vals = [_value(x) for x in c.children[:-1]]
            cases.append({"values": vals, "arm": _decl(c.children[-1])})
        elif c.data == "default_spec":
            default = _decl(c.children[0])
    return disc, cases, default


def _resolve_num(v, constants):
    if isinstance(v, str):
        return constants.get(v, v)
    return v


def _fix_nums(item, constants):
    for k in ("max", "size"):
        if k in item:
            item[k] = _resolve_num(item[k], constants)
    return item


def build(x_files):
    global _pending_unions
    _pending_unions = []
    parser = _parser()
    out = {"sources": [], "constants": {}, "enums": {}, "typedefs": {},
           "structs": {}, "unions": {}, "programs": {}}
    trees = []
    for p in x_files:
        raw = pathlib.Path(p).read_bytes()
        out["sources"].append({"file": pathlib.Path(p).name,
                               "sha256": hashlib.sha256(raw).hexdigest(),
                               "lines": raw.decode().count("\n") + 1})
        trees.append((pathlib.Path(p).name, parser.parse(raw.decode())))

    defs = []
    for fname, tree in trees:
        for d in tree.children:
            if not _is_tree(d) or d.data != "definition":
                continue
            inner = d.children[0]
            if not _is_tree(inner):
                continue
            if inner.data == "constant_def":
                out["constants"][_ident(inner.children[0])] = _value(inner.children[1])
            else:
                defs.append((fname, inner))

    C = out["constants"]
    for fname, n in defs:
        if n.data in ("pragma_def", "passthru_def"):
            continue
        if n.data == "typedef":
            item = _fix_nums(_decl(n.children[0]), C)
            out["typedefs"][item["name"]] = {
                "_from": fname, **{k: v for k, v in item.items() if k != "name"}}
        elif n.data == "enum":
            out["enums"][_ident(n.children[0])] = {
                "_from": fname, "values": _enum_body(n.children[1])}
        elif n.data == "struct":
            out["structs"][_ident(n.children[0])] = {
                "_from": fname,
                "fields": [_fix_nums(f, C) for f in _struct_body(n.children[1])]}
        elif n.data == "union":
            disc, cases, default = _union_body(n.children[1])
            out["unions"][_ident(n.children[0])] = {
                "_from": fname, "discriminant": _fix_nums(disc, C),
                "cases": [{"values": c["values"], "arm": _fix_nums(c["arm"], C)}
                          for c in cases],
                "default": _fix_nums(default, C) if default else None}
            _pending_unions.append(_ident(n.children[0]))
        elif n.data == "program_def":
            pname = _ident(n.children[0])
            pnum = _value(n.children[-1])
            vers = {}
            for v in n.children[1:-1]:
                if not _is_tree(v) or v.data != "version_def":
                    continue
                vname = _ident(v.children[0])
                vnum = _value(v.children[-1])
                procs = {}
                for pr in v.children[1:-1]:
                    if not _is_tree(pr) or pr.data != "procedure_def":
                        continue
                    res = _typespec(pr.children[0])
                    nm = _ident(pr.children[1])
                    arg = _typespec(pr.children[2])
                    num = _value(pr.children[3])
                    procs[nm] = {"number": num,
                                 "arg": None if arg == "void" else arg,
                                 "res": None if res == "void" else res}
                vers[str(vnum)] = {"name": vname, "procs": procs}
            out["programs"][pname] = {"_from": fname, "number": pnum, "versions": vers}
        else:
            raise SystemExit(f"unknown definition rule: {n.data}")
    _resolve_case_values(out)
    _validate(out)
    return out


BOOL_LITERALS = {"FALSE": 0, "TRUE": 1}


def _resolve_case_values(tab):
    names = dict(BOOL_LITERALS)
    names.update(tab["constants"])
    for e in tab["enums"].values():
        for k, v in e["values"].items():
            names.setdefault(k, v)
    bad = []
    for un, u in tab["unions"].items():
        for c in u["cases"]:
            ints = []
            for v in c["values"]:
                if isinstance(v, int):
                    ints.append(v)
                elif v in names:
                    ints.append(names[v])
                else:
                    ints.append(None)
                    bad.append(f"union {un} case {v!r}")
            c["values_int"] = ints
    if bad:
        print(f"  !! {len(bad)} case labels did not resolve to a value: "
              + ", ".join(bad[:6]), file=sys.stderr)


def _validate(tab):
    known = (set(tab["typedefs"]) | set(tab["enums"]) | set(tab["structs"])
             | set(tab["unions"]) | set(BUILTIN))
    bad = []

    def chk(item, where):
        ty = item.get("type")
        if ty and ty not in known:
            bad.append(f"{where}: type {ty!r}")

    for n, s in tab["structs"].items():
        for f in s["fields"]:
            chk(f, f"struct {n}.{f.get('name')}")
    for n, u in tab["unions"].items():
        chk(u["discriminant"], f"the discriminator of union {n}")
        for c in u["cases"]:
            chk(c["arm"], f"union {n} case {c['values']}")
        if u["default"]:
            chk(u["default"], f"union {n} default")
    for n, d in tab["typedefs"].items():
        chk(d, f"typedef {n}")
    for pn, p in tab["programs"].items():
        for vn, ver in p["versions"].items():
            for prn, pr in ver["procs"].items():
                for k in ("arg", "res"):
                    if pr[k] and pr[k] not in known:
                        bad.append(f"{pn} v{vn} {prn}.{k}: type {pr[k]!r}")
    if bad:
        raise SystemExit("there is a type that does not resolve - the table is not written:\n  "
                         + "\n  ".join(f"{b}" for b in bad[:40])
                         + (f"\n  ... and {len(bad) - 40} more" if len(bad) > 40 else ""))

    unresolved = []
    for n, s in tab["structs"].items():
        for f in s["fields"]:
            for k in ("max", "size"):
                if isinstance(f.get(k), str):
                    unresolved.append(f"struct {n}.{f['name']}.{k}={f[k]}")
    if unresolved:
        print(f"  !! {len(unresolved)} sizes did not resolve to a constant (it only affects verification and encoding): "
              + ", ".join(unresolved[:5]), file=sys.stderr)


EXTEND_SUFFIX = "__extend"


def _apply_extends(tab):
    added = []
    for kind in ("enums", "unions"):
        for name in [n for n in tab[kind] if n.endswith(EXTEND_SUFFIX)]:
            base = name[: -len(EXTEND_SUFFIX)]
            ext = tab[kind].pop(name)
            if base not in tab[kind]:
                raise SystemExit(f"{name}: the base {base} to add to is missing")
            if kind == "enums":
                dup = set(ext["values"]) & set(tab[kind][base]["values"])
                if dup:
                    raise SystemExit(f"{name}: values that are already there {sorted(dup)}")
                tab[kind][base]["values"].update(ext["values"])
                added.append(f"{len(ext['values'])} values to {base}")
            else:
                have = {v for c in tab[kind][base]["cases"] for v in c["values"]}
                dup = [v for c in ext["cases"] for v in c["values"] if v in have]
                if dup:
                    raise SystemExit(f"{name}: arms that are already there {dup}")
                tab[kind][base]["cases"] += ext["cases"]
                added.append(f"{len(ext['cases'])} arms to {base}")
    return added


def main(argv):
    if len(argv) < 3:
        sys.exit(USAGE)
    dst, xs = argv[1], argv[2:]
    tab = build(xs)
    for line in _apply_extends(tab):
        print(f"  added: {line}")
    pathlib.Path(dst).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(dst).write_text(json.dumps(tab, ensure_ascii=False, indent=1) + "\n")
    nproc = sum(len(ver["procs"])
                for p in tab["programs"].values() for ver in p["versions"].values())
    print(f"→ {dst}")
    print(f"  inputs {len(tab['sources'])} · constants {len(tab['constants'])} · "
          f"enums {len(tab['enums'])} · typedefs {len(tab['typedefs'])} · "
          f"structs {len(tab['structs'])} · unions {len(tab['unions'])}")
    for pn, p in tab["programs"].items():
        for vn, ver in p["versions"].items():
            print(f"  {pn} {p['number']} v{vn} - {len(ver['procs'])} procedures")
    print(f"  {nproc} procedures in all")


if __name__ == "__main__":
    main(sys.argv)
