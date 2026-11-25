#!/usr/bin/env python3
"""**Takes the context unrelated to the diagnosis out of a prompt**.





**What can be taken out is known by the generator.** `gen_prompts.py` writes
`<!--trim N-->` in front of a section that candidate does not need (the larger the N, the sooner it goes). Here
only that mark is looked at and sections are dropped until it is within budget - which section is needed is not judged again here.

  python3 bin/trim_prompt.py <in.md> <out.md> [--budget BYTES] [--drop-one]

`--drop-one` drops only the one group of highest priority, regardless of the budget (used to shrink
it one step at a time on each cut).
"""
import argparse
import pathlib
import re
import sys

MARK = re.compile(r"^<!--trim (\d+)-->\s*$")


def sections(lines):
    out, cur, pri, started = [], [], None, False
    for l in lines:
        m = MARK.match(l)
        if m:
            if cur:
                out.append((pri, cur))
            cur, pri, started = [], int(m.group(1)), False
            continue
        if l.startswith("## "):
            if pri is not None and not started:
                started = True
                cur.append(l)
                continue
            if cur:
                out.append((pri, cur))
            cur, pri, started = [l], None, False
            continue
        cur.append(l)
    if cur:
        out.append((pri, cur))
    return out


def size(secs):
    return sum(sum(len(l) + 1 for l in ls) for _q, ls in secs)


def trim(text, budget=None, drop_one=False):
    secs = sections(text.splitlines())
    order = sorted({p for p, _ in secs if p is not None}, reverse=True)
    dropped, cut = 0, 0
    for p in order:
        if not drop_one and budget is not None and size(secs) <= budget:
            break
        keep, n, c = [], 0, 0
        for q, ls in secs:
            if q == p:
                n += 1
                c += sum(len(l) + 1 for l in ls)
                continue
            keep.append((q, ls))
        secs, dropped, cut = keep, dropped + n, cut + c
        if drop_one:
            break
    return ("\n".join(l for _q, ls in secs for l in ls) + "\n", dropped, cut)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("src")
    ap.add_argument("dst")
    ap.add_argument("--budget", type=int, default=None)
    ap.add_argument("--drop-one", action="store_true")
    a = ap.parse_args(argv[1:])
    t = pathlib.Path(a.src).read_text()
    out, n, cut = trim(t, a.budget, a.drop_one)
    pathlib.Path(a.dst).write_text(out)
    print(f"  shortened the prompt: {n} sections · {cut} bytes "
          f"({len(t)} → {len(out)}) → {a.dst}")
    return 0 if n else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
