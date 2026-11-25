#!/usr/bin/env python3
"""Limit KCSAN instrumentation to the S0 scope, so watchpoints are installed only there.

        kcsan_scope.py --check     look at the current state (changes nothing)
        kcsan_scope.py --apply     apply it to the kernel tree
        kcsan_scope.py --revert    undo it
        kcsan_scope.py --list      print the objects that are in scope


    `CONFIG_KCSAN=y` instruments the **whole kernel**, and the S0 scope is about
    1% of this tree's .c files.  Watchpoints installed in the other 99% take the
    `udelay_task` delay with them: a measured round spent 26.5 s per run against
      4.0 s for the same harness under kasan, and one out-of-scope function
        accounted for most of its out-of-scope reports.
      
    


    
        $(KCSAN_SANITIZE_<obj>.o)$(KCSAN_SANITIZE)$(is-kernel-object)
        
    The build decision lives in `scripts/Makefile.lib`; this inserts one
    `$(KCSAN_DEFAULT)` into it, so a build with `KCSAN_DEFAULT=n` instruments
    nothing by default and only the in-scope objects are turned back on with
        
        
        


    Races with out-of-scope code are not lost: with
    `CONFIG_KCSAN_REPORT_RACE_UNKNOWN_ORIGIN=y` one instrumented side is enough
    and the report says `race at unknown origin`.


    The edits are wrapped in a `LAB-KCSAN-SCOPE` marker, so `--revert`
    removes exactly them; the original stays as `<file>.kcsan-orig`.
"""
import argparse
import json
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
PREP = HERE.parent
SRC = pathlib.Path(os.environ.get("SRC")
                   or os.environ.get("KERNEL_SRC")
                   or PREP / "work/src/linux-7.3.1")
SURFACE = pathlib.Path(os.environ.get("SURFACE", PREP / "surface.jsonl"))

BEGIN = "# >>> LAB-KCSAN-SCOPE (generated — do not edit by hand)"
END = "# <<< LAB-KCSAN-SCOPE"
LIB = "scripts/Makefile.lib"
LIB_OLD = ("\t$(KCSAN_SANITIZE_$(target-stem).o)$(KCSAN_SANITIZE)"
           "$(is-kernel-object)), \\")
LIB_NEW = ("\t$(KCSAN_SANITIZE_$(target-stem).o)$(KCSAN_SANITIZE)"
           "$(KCSAN_DEFAULT)$(is-kernel-object)), \\")


def scope_files():
    if not SURFACE.is_file():
        sys.exit(f"no surface: {SURFACE}")
    out = set()
    for line in SURFACE.read_text(errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except Exception:
            continue
        f = r.get("file")
        if f and str(f).endswith(".c"):
            out.add(str(f))
    return sorted(out)


def by_dir(files):
    d = {}
    missing = []
    for f in files:
        p = SRC / f
        if not p.is_file():
            missing.append(f)
            continue
        d.setdefault(str(pathlib.Path(f).parent), []).append(
            pathlib.Path(f).stem + ".o")
    return {k: sorted(set(v)) for k, v in sorted(d.items())}, missing


def block(objs):
    L = [BEGIN,
         "# Instrument only the S0 scope (remotely reachable) with KCSAN. Build with",
         "# `make KCSAN_DEFAULT=n` - that makes the default off and turns on only the below.",
         "# Written by bin/kcsan_scope.py. Remove it with --revert."]
    L += [f"KCSAN_SANITIZE_{o} := y" for o in objs]
    L.append(END)
    return "\n".join(L) + "\n"


def strip_block(text):
    return re.sub(re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?",
                  "", text, flags=re.S)


def patch_lib(apply_):
    p = SRC / LIB
    t = p.read_text()
    if LIB_NEW.strip() in t:
        return "already done"
    if LIB_OLD.strip() not in t:
        return f"!! could not find the decision ({LIB}) - a different kernel. Not touching it"
    if not apply_:
        return "can be changed"
    orig = p.with_suffix(p.suffix + ".kcsan-orig")
    if not orig.exists():
        orig.write_text(t)
    p.write_text(t.replace(LIB_OLD, LIB_NEW))
    return "changed"


def revert_lib():
    p = SRC / LIB
    t = p.read_text()
    if LIB_NEW.strip() not in t:
        return "nothing to undo"
    p.write_text(t.replace(LIB_NEW, LIB_OLD))
    return "undone"


def main(argv):
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--apply", action="store_true")
    g.add_argument("--revert", action="store_true")
    g.add_argument("--list", action="store_true")
    a = ap.parse_args(argv[1:])

    files = scope_files()
    dirs, missing = by_dir(files)
    nobj = sum(len(v) for v in dirs.values())
    total_c = sum(1 for _ in SRC.rglob("*.c"))

    if a.list:
        for d, objs in dirs.items():
            print(f"{d}: {' '.join(objs)}")
        return 0

    print(f"kernel tree  {SRC}")
    print(f"S0 scope     {len(files)} files · {nobj} objects in the tree "
          f"· {len(dirs)} directories")
    print(f"           of {total_c} .c files in total "
          f"{100.0 * nobj / max(total_c, 1):.1f}%")
    if missing:
        print(f"           {len(missing)} files are not in the tree (skipped): "
              f"{missing[:3]}")

    if a.revert:
        print(f"\n{LIB}: {revert_lib()}")
        n = 0
        for d in dirs:
            mk = SRC / d / "Makefile"
            if not mk.is_file():
                continue
            t = mk.read_text()
            if BEGIN in t:
                mk.write_text(strip_block(t))
                n += 1
        print(f"removed the block from {n} Makefiles")
        return 0

    print(f"\n{LIB}: {patch_lib(a.apply)}")
    todo, done = [], []
    for d, objs in dirs.items():
        mk = SRC / d / "Makefile"
        if not mk.is_file():
            todo.append((d, None))
            continue
        t = mk.read_text()
        want = block(objs)
        if BEGIN in t and strip_block(t) + want == t.replace(
                strip_block(t), strip_block(t)) or want in t:
            done.append(d)
            continue
        if a.apply:
            orig = mk.with_suffix(mk.suffix + ".kcsan-orig")
            if not orig.exists():
                orig.write_text(t)
            mk.write_text(strip_block(t).rstrip("\n") + "\n\n" + want)
            done.append(d)
        else:
            todo.append((d, len(objs)))

    if a.apply:
        print(f"put the block into {len(done)} Makefiles")
        print("\nnow build like this:")
        print(f"  make -C {SRC} O={PREP}/work/build/kcsan "
              f"KCSAN_DEFAULT=n LLVM=1 -j$(nproc)")
    else:
        print(f"{len(todo)} Makefiles to change · {len(done)} already done")
        for d, n in todo[:20]:
            print(f"  {d}: " + (f"{n} objects" if n else "no Makefile"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
