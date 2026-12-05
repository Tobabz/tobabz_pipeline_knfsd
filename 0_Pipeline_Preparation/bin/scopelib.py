#!/usr/bin/env python3
"""The single source for **reading** the scope: scope.json holds the list, this holds the reading.


  The list is in one place, but the reading used to differ per consumer: some
    consumers recursed into subdirectories and some did not, so in-scope
    subdirectories were in the map while gcov never collected them - 307 rows
    where "measured and never ran" could not be told from "never measured".
    
  
    
    
  
  
  

  Those directories can be measured: `CONFIG_GCOV_PROFILE_ALL=y` and the
  .gcno files are in the build tree.  They were modules that were not loaded,
  which is "collected, no .gcda" = ran zero times, a fact worth recording.
  

So **the scope recurses**, written once here and read by every consumer.

There are two exceptions. `files` names exact files, and `file_globs` uses
POSIX path globs without turning their parent directory into scope.

usage:
      scopelib.py gcov-dirs <PREP> <BUILD_TREE>   collection directories, one per line
      scopelib.py dirs <PREP>                     scope.json's dirs as they are
"""
import json
import os
import pathlib
import sys


def load(prep):
    p = pathlib.Path(prep) / "scope.json"
    if not p.is_file():
        raise SystemExit(f"no scope.json: {p} - it is the single source of the scope")
    return json.loads(p.read_text(encoding="utf-8"))


def prefixes(prep):
    d = load(prep)
    return tuple(d["dirs"]) + tuple(d["files"])


def file_globs(prep):
    return tuple(load(prep).get("file_globs") or ())


def excludes(prep):
    return tuple(load(prep).get("exclude_dirs") or ())


def in_scope(path, pref, prep=None, globs=()):
    path = str(path or "").replace("\\", "/")
    exact = False
    if path:
        exact = any(pathlib.PurePosixPath(path).match(g) for g in globs)
    if not path or (not path.startswith(tuple(pref)) and not exact):
        return False
    if prep is not None and path.startswith(excludes(prep)):
        return False
    return True


def ok(prep, path):
    return in_scope(path, prefixes(prep), prep, file_globs(prep))


def matched_files(prep, tree):
    d = load(prep)
    root = pathlib.Path(tree)
    out = [str(x).replace("\\", "/") for x in d.get("files") or ()
           if (root / x).is_file()]
    for pat in d.get("file_globs") or ():
        out.extend(p.relative_to(root).as_posix() for p in root.glob(pat) if p.is_file())
    return tuple(dict.fromkeys(sorted(out)))


def gated_prefixes(prep):
    return tuple(load(prep)["gated_dirs"])


def _walk(tree, base):
    root = pathlib.Path(tree) / base
    if not root.is_dir():
        return
    for cur, _subs, files in os.walk(root):
        rel = os.path.relpath(cur, tree).replace(os.sep, "/")
        yield rel + "/", sum(1 for f in files if f.endswith(".gcno"))


def gcov_survey(prep, tree):
    d = load(prep)
    hit, nog, absent = {}, [], []
    for base in list(d["dirs"]) + list(d.get("gcov_extra_dirs") or []):
        b = base.rstrip("/")
        if not (pathlib.Path(tree) / b).is_dir():
            absent.append(base)
            continue
        for rel, n in _walk(tree, b):
            if n:
                hit[rel] = n
            else:
                nog.append(rel)
    for f in d.get("files") or []:
        rel = os.path.dirname(f)
        if not rel:
            continue
        rel += "/"
        p = pathlib.Path(tree) / rel.rstrip("/")
        if not p.is_dir():
            absent.append(rel)
            continue
        n = sum(1 for x in p.iterdir() if x.name.endswith(".gcno"))
        if n:
            hit.setdefault(rel, n)
        elif rel not in hit:
            nog.append(rel)
    return {
        "tree": str(tree),
        "dirs": sorted(hit),
        "gcno": {k: hit[k] for k in sorted(hit)},
        "no_gcno": sorted(set(nog) - set(hit)),
        "absent": sorted(set(absent)),
    }


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    cmd = argv[1]
    if cmd == "ok":
        return 0 if ok(argv[2], argv[3] if len(argv) > 3 else "") else 1
    if cmd == "dirs":
        print("\n".join(load(argv[2])["dirs"]))
    elif cmd == "gcov-dirs":
        if len(argv) < 4:
            raise SystemExit("usage: scopelib.py gcov-dirs <PREP> <BUILD_TREE>")
        print("\n".join(gcov_survey(argv[2], argv[3])["dirs"]))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv) or 0)
