import os
import pathlib
import re
import sys


_SKIP_KW = re.compile(
    r"^(if|for|while|switch|do|else|return|case|default|goto|typedef|"
    r"extern|static_assert|_Static_assert|asm|__asm__|EXPORT_SYMBOL\w*|MODULE_\w+|"
    r"DEFINE_\w+|DECLARE_\w+|TRACE_EVENT\w*|SYSCALL_DEFINE\d|__setup|module_\w+)\b"
)
_IDENT_BEFORE = re.compile(r"(\w+)\s*$")

_ANNOT = frozenset(
    """__acquires __releases __must_hold __printf __scanf __attribute__ __attribute
    __aligned __section __alias __alloc_size __assume_aligned __counted_by __access
    __diagnose_as __nonnull __malloc __cold __copy __no_sanitize __fix_address
    __nonstring __designated_init __cleanup __sentinel __ro_after_init""".split()
)


def _strip(src: str) -> str:
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif c == "\\" and i + 1 < n and src[i + 1] == "\n":
            i += 2
        else:
            i += 1
    return "".join(out)


def _cont_lines(src: str) -> set:
    cont, nxt = set(), False
    for no, ln in enumerate(src.split("\n"), 1):
        if nxt:
            cont.add(no)
        nxt = ln.endswith("\\")
    return cont


def scan(src: str):
    clean = _strip(src)
    lines = clean.split("\n")
    raw = src.split("\n")
    cont = _cont_lines(src)
    out, i, n = [], 0, len(lines)

    while i < n:
        ln = lines[i]
        no = i + 1
        if not ln or ln[0] in " \t#}" or no in cont or _SKIP_KW.match(ln):
            i += 1
            continue

        j, depth, opened, bad = i, 0, None, False
        cands = []
        while j < n and j - i < 32:
            s = lines[j]
            for pos, ch in enumerate(s):
                if ch == "(":
                    if depth == 0:
                        m = _IDENT_BEFORE.search(s[:pos])
                        if m:
                            cands.append(m.group(1))
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif depth == 0 and ch == "{":
                    if not cands:
                        bad = True
                    else:
                        opened = j
                    break
                elif depth == 0 and ch in ";=":
                    bad = True
                    break
            if opened is not None or bad:
                break
            j += 1
        if opened is None or bad or not cands:
            i += 1
            continue

        real = [c for c in cands if c not in _ANNOT]
        name = real[-1] if real else cands[-1]
        end = None
        first = lines[opened]
        if first.count("{") - first.count("}") <= 0 and "}" in first:
            end = opened
        else:
            for k in range(opened + 1, min(n, opened + 4000)):
                if lines[k].startswith("}"):
                    end = k
                    break
        if end is None:
            i += 1
            continue

        start = i
        while start > 0:
            p = raw[start - 1].rstrip()
            if (
                p
                and p[0] not in " \t#}/*"
                and start not in cont
                and not p.endswith((";", "{", "}", ")", ","))
                and not _SKIP_KW.match(p)
            ):
                start -= 1
            else:
                break

        out.append((name, start + 1, end + 1))
        i = end + 1

    return out


def ranges(path: str):
    with open(path, encoding="utf-8", errors="replace") as f:
        return scan(f.read())


def _verify(prep: str):
    import json
    import pathlib

    rows = [json.loads(l) for l in open(f"{prep}/surface.jsonl")]
    src = pathlib.Path(prep) / (os.environ.get("KERNEL_SRC")
                            or "work/src/linux-7.4-rc4")
    byfile = {}
    for r in rows:
        if r["line"]:
            byfile.setdefault(r["file"], {})[r["fn"]] = tuple(r["line"])

    exact = wider = missing = extra_fn = notbuilt = 0
    worst = []
    for rel, want in sorted(byfile.items()):
        p = src / rel
        if not p.exists():
            continue
        got = {}
        for n_, a_, b_ in scan(p.read_text(errors="replace")):
            got.setdefault(n_, []).append((a_, b_))
        for fn, (a, b) in want.items():
            if fn not in got:
                missing += 1
                worst.append(("MISS", rel, fn, (a, b), None))
                continue
            ga, gb = min(got[fn], key=lambda r: abs(r[0] - a) + abs(r[1] - b))
            if (ga, gb) == (a, b):
                exact += 1
            elif ga < a and gb == b:
                wider += 1
            elif a == b:
                notbuilt += 1
            else:
                worst.append(("DIFF", rel, fn, (a, b), (ga, gb)))
        extra_fn += len(set(got) - set(want))

    tot = exact + wider + notbuilt + len(worst)
    diff = [w for w in worst if w[0] == "DIFF"]
    print(f"compared with the {tot} ranges of surface.jsonl:")
    print(f"  exact match          {exact:5d}  ({100*exact/tot:.1f}%)")
    print(f"  return-type line in (intended) {wider:5d}  ({100*wider/tot:.1f}%)")
    print(f"  recovered a 0-length S0 row   {notbuilt:5d}  ({100*notbuilt/tot:.1f}%)")
    print(f"  not found            {missing:5d}  ({100*missing/tot:.1f}%)")
    print(f"  range mismatch       {len(diff):5d}  ({100*len(diff)/tot:.1f}%)")
    print(f"  functions found that are not in the S0 map: {extra_fn}")
    for kind, rel, fn, w, g in worst[:14]:
        print(f"    [{kind}] {rel}:{fn} surface={w} scan={g}")


_USAGE = """Function boundary scanner.

  cfuncs.py FILE              the function ranges of that file (TSV: start, end, name)
  cfuncs.py --verify [PREP]   compare with S0's surface.jsonl ranges (default: ../0_Pipeline_Preparation)
"""

if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print(_USAGE)
        raise SystemExit(0 if args else 2)
    if args[0] == "--verify":
        prep = args[1] if len(args) > 1 else str(
            pathlib.Path(__file__).resolve().parent.parent.parent
            / "0_Pipeline_Preparation"
        )
        if not (pathlib.Path(prep) / "surface.jsonl").exists():
            print(f"could not find the S0 output: {prep}/surface.jsonl", file=sys.stderr)
            raise SystemExit(2)
        _verify(prep)
    else:
        for name, a, b in ranges(args[0]):
            print(f"{a}\t{b}\t{name}")
