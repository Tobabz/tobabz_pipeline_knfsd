#!/usr/bin/env bash
# Thin shim: the per-prompt call loop now runs on LangChain + LangGraph in the
# `langorch` package at the repo root.  The name and the positional arguments
# are kept so run_s1.sh, run_hunters.sh, rederive.py and the README still work:
#
#   run_codex.sh <triage|hunt|form|relocate> <prompt_dir> <out_dir> [agent] [limit]
#
# The interpreter is $LANG_PYTHON (or $PYTHON), else the repo venv's python,
# else python3.  It needs the packages of requirements-langchain.txt.
set -uo pipefail
S1="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S1/.." && pwd)"
PY="${LANG_PYTHON:-${PYTHON:-}}"
if [ -z "$PY" ]; then
  for c in "$ROOT/0_Pipeline_Preparation/work/venv/bin/python" "${HOME:-}/.venvs/tobabz-lang/bin/python"; do
    if [ -x "$c" ]; then PY="$c"; break; fi
  done
fi
[ -n "$PY" ] || PY=python3
if ! "$PY" -c 'import langchain_openai, langgraph' >/dev/null 2>&1; then
  echo "the LangChain runtime is missing for $PY - install requirements-langchain.txt in the repo venv (see README) or point LANG_PYTHON at a python that has it" >&2
  exit 1
fi
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
exec "$PY" -m langorch codex "$@"
