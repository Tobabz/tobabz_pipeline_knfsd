#!/usr/bin/env python3
""" - **a table of the dedicated slab caches the in-scope files make**.

Why: a leak signal that fired on a slab count only brings "which cache grew". If what grew is a
**shared** cache like `kmalloc-*`, or another subsystem's cache, that signal has
**no place** - it is not a basis for saying our code leaked.
A dedicated cache is one **whose creating place is an in-scope file**. That is a fact that can be taken
from the source once, so it is made into a table (neither the lab nor an LLM is used).

  python3 bin/scope_caches.py [runs/<round>]

`kmem_cache_create("name", ...)` has the name as its first argument, and in `KMEM_CACHE(struct, ...)`
the struct name is the cache name as it is (`include/linux/slab.h`).
"""
import importlib.util
import json
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "0_Pipeline_Preparation/work/src"
RE_CREATE = re.compile(r'kmem_cache_create(?:_usercopy)?\s*\(\s*"([A-Za-z0-9_.-]+)"')
RE_MACRO = re.compile(r'KMEM_CACHE(?:_USERCOPY)?\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)')


def prefixes():
    p = ROOT / "bin/acceptance.py"
    sp = importlib.util.spec_from_file_location("_acc_sc", str(p))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return tuple(m.s0_prefixes())


def main(argv):
    if len(argv) < 2:
        print("the round directory has to be given (for example runs/<round>)")
        return 2
    rd = ROOT / argv[1]
    pre = prefixes()
    if not pre:
        print("!! could not read the S0 prefixes - the table is not made")
        return 2
    _ks = os.environ.get("KERNEL_SRC")
    trees = ([pathlib.Path(_ks)] if _ks
             else sorted(p for p in SRC.glob("linux-*") if p.is_dir()))
    if not trees:
        print(f"!! there is no kernel source ({SRC})")
        return 2
    tree = trees[-1]
    rows = []
    for d in pre:
        base = tree / d
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.c")):
            t = p.read_text(errors="replace")
            for m in RE_CREATE.finditer(t):
                rows.append({"cache": m.group(1),
                             "file": str(p.relative_to(tree)), "how": "name"})
            for m in RE_MACRO.finditer(t):
                rows.append({"cache": m.group(1),
                             "file": str(p.relative_to(tree)), "how": "KMEM_CACHE"})
    doc = {"_why": __doc__.strip().splitlines()[0],
           "source": str(tree.relative_to(ROOT)),
           "prefixes": list(pre),
           "caches": sorted({r["cache"] for r in rows}),
           "rows": rows}
    out = rd / "4_fuzz/scope_caches.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8")
    print(f"== {len(doc['caches'])} dedicated caches -> {out}")
    for c in doc["caches"]:
        f = sorted({r["file"] for r in rows if r["cache"] == c})
        print(f"   {c:24s} {' · '.join(f)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
