"""Command line for the LangChain runtime.

  python -m langorch codex <role> <prompt_dir> <out_dir> [agent] [limit]
  python -m langorch gen   <prompt_dir> <out_dir>
  python -m langorch tracing-status

The positional arguments of `codex` are the ones the old run_codex.sh took:
for `hunt` the 4th argument is the lens and the 5th is the limit; for
`triage`, `form` and `relocate` the 4th argument is the limit.
"""
from __future__ import annotations

import asyncio
import json
import sys

from . import tracing as T


def _codex(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: python -m langorch codex <role> <prompt_dir> <out_dir> "
              "[agent] [limit]", file=sys.stderr)
        return 2
    role, pdir, odir = argv[0], argv[1], argv[2]
    rest = argv[3:]
    if role == "hunt":
        if not rest or not rest[0].strip():
            print("agent is missing - give the lens (memory|lifetime|concurrency)",
                  file=sys.stderr)
            return 2
        agent = rest[0]
        try:
            limit = int(rest[1]) if len(rest) > 1 and rest[1].strip() else 0
        except ValueError:
            print(f"limit={rest[1]!r} is not an integer", file=sys.stderr)
            return 2
    elif role in ("triage", "form", "relocate"):
        agent = "form" if role == "form" else role
        try:
            limit = int(rest[0]) if rest and rest[0].strip() else 0
        except ValueError:
            print(f"limit={rest[0]!r} is not an integer", file=sys.stderr)
            return 2
    else:
        print("role is triage|hunt|form|relocate", file=sys.stderr)
        return 2

    from .app import run_codex_role

    T.configure()
    try:
        return asyncio.run(run_codex_role(role, pdir, odir, agent=agent, limit=limit))
    except KeyboardInterrupt:
        return 130


def _gen(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: python -m langorch gen <prompt_dir> <out_dir>", file=sys.stderr)
        return 2
    from .app import run_gen

    T.configure()
    try:
        return asyncio.run(run_gen(argv[0], argv[1]))
    except KeyboardInterrupt:
        return 130


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: python -m langorch {codex|gen|tracing-status} ...",
              file=sys.stderr)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd in ("-h", "--help"):
        print(__doc__)
        return 0
    if cmd == "codex":
        return _codex(rest)
    if cmd == "gen":
        return _gen(rest)
    if cmd == "tracing-status":
        st = T.configure()
        print(json.dumps({"langsmith": st}, ensure_ascii=False))
        return 0
    print(f"unknown command {cmd!r}", file=sys.stderr)
    return 2
