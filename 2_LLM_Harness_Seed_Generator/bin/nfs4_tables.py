#!/usr/bin/env python3
import hashlib
import json
import os
import pathlib
import re
import sys

USAGE = "usage: nfs4_tables.py OUT.json   (the environment variables PREP, SRC)"

PREP = os.environ.get(
    "PREP", str(pathlib.Path(__file__).resolve().parents[2] / "0_Pipeline_Preparation"))
SRC = (os.environ.get("SRC") or os.environ.get("KERNEL_SRC")
       or str(pathlib.Path(PREP) / "work/src/linux-7.4-rc4"))

OPNUM_H = "include/linux/nfs4.h"
DEC_C = "fs/nfsd/nfs4xdr.c"
OPS_C = "fs/nfsd/nfs4proc.c"


def _read(rel):
    p = pathlib.Path(SRC) / rel
    if not p.exists():
        sys.exit(f"missing: {p}")
    raw = p.read_bytes()
    return raw.decode("utf-8", "replace"), hashlib.sha256(raw).hexdigest()


def _enum_block(text, name):
    m = re.search(r"enum\s+" + re.escape(name) + r"\s*\{", text)
    if not m:
        sys.exit(f"could not find the {name} enum")
    i = m.end()
    depth = 1
    while depth and i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
        i += 1
    return text[m.end():i - 1]


def opnums():
    text, sha = _read(OPNUM_H)
    body = _enum_block(text, "nfs_opnum4")
    out = {}
    for name, val in re.findall(r"(OP_[A-Z0-9_]+)\s*=\s*(0x[0-9a-fA-F]+|\d+)", body):
        out[name] = int(val, 0)
    return out, sha


def _table_entries(text, table_re):
    m = re.search(table_re, text)
    if not m:
        return None
    i = m.end()
    depth = 1
    start = i
    while depth and i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
        i += 1
    return text[start:i - 1]


def decoders():
    text, sha = _read(DEC_C)
    body = _table_entries(text, r"nfsd4_dec\s+nfsd4_dec_ops\[\]\s*=\s*\{")
    if body is None:
        sys.exit("could not find the nfsd4_dec_ops table")
    out = {}
    for op, fn in re.findall(r"\[(OP_[A-Z0-9_]+)\]\s*=\s*([A-Za-z0-9_]+)", body):
        out[op] = fn
    return out, sha


def ops_flags():
    text, sha = _read(OPS_C)
    body = _table_entries(text, r"nfsd4_operation\s+nfsd4_ops\[\]\s*=\s*\{")
    if body is None:
        sys.exit("could not find the nfsd4_ops table")
    out = {}
    for m in re.finditer(r"\[(OP_[A-Z0-9_]+)\]\s*=\s*\{", body):
        op = m.group(1)
        j = m.end()
        depth = 1
        while depth and j < len(body):
            if body[j] == "{":
                depth += 1
            elif body[j] == "}":
                depth -= 1
            j += 1
        ent = body[m.end():j - 1]
        fm = re.search(r"\.op_flags\s*=\s*([^,\n]+(?:\|\s*[^,\n]+)*)", ent)
        flags = []
        if fm:
            flags = [x.strip() for x in fm.group(1).split("|") if x.strip()]
        func = re.search(r"\.op_func\s*=\s*([A-Za-z0-9_]+)", ent)
        out[op] = {"flags": flags, "func": func.group(1) if func else None}
    return out, sha


def build():
    nums, sha_h = opnums()
    dec, sha_x = decoders()
    flg, sha_p = ops_flags()
    ops = {}
    for name, num in sorted(nums.items(), key=lambda kv: kv[1]):
        d = dec.get(name)
        f = flg.get(name, {})
        ops[name] = {
            "number": num,
            "decoder": d,
            "supported": bool(d) and d != "nfsd4_decode_notsupp",
            "flags": f.get("flags", []),
            "func": f.get("func"),
        }
    return {
        "sources": [
            {"file": OPNUM_H, "sha256": sha_h},
            {"file": DEC_C, "sha256": sha_x},
            {"file": OPS_C, "sha256": sha_p},
        ],
        "program": {"name": "nfs", "number": 100003,
                    "versions": {"4": {"procs": {
                        "NULL": {"number": 0, "arg": None, "res": None},
                        "COMPOUND": {"number": 1, "arg": "COMPOUND4args",
                                     "res": "COMPOUND4res"}}}}},
        "ops": ops,
    }


def main(argv):
    if len(argv) < 2:
        sys.exit(USAGE)
    tab = build()
    dst = pathlib.Path(argv[1])
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(tab, ensure_ascii=False, indent=1) + "\n")
    ops = tab["ops"]
    sup = [n for n, o in ops.items() if o["supported"]]
    notsupp = [n for n, o in ops.items() if o["decoder"] == "nfsd4_decode_notsupp"]
    nodec = [n for n, o in ops.items() if not o["decoder"]]
    print(f"→ {dst}")
    print(f"  {len(ops)} ops · the server takes {len(sup)} · "
          f"notsupp {len(notsupp)} · no decoder {len(nodec)}")
    if notsupp:
        print(f"  notsupp: {sorted(notsupp)}")
    if nodec:
        print(f"  no decoder: {sorted(nodec)}")
    first = sorted(n for n, o in ops.items() if "ALLOWED_AS_FIRST_OP" in o["flags"])
    nofh = sorted(n for n, o in ops.items() if "ALLOWED_WITHOUT_FH" in o["flags"])
    print(f"  may be the first op of a COMPOUND {len(first)}: {first}")
    print(f"  possible with no filehandle {len(nofh)}: {nofh}")


if __name__ == "__main__":
    main(sys.argv)
