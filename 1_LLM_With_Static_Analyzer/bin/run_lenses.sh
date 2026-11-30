#!/usr/bin/env bash
set -uo pipefail

S1="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rank="${1:?priority.jsonl}"; bdir="${2:?bundle prompts}"; hdir="${3:?hunt output}"
shift 3
agents=("$@")
[ "${#agents[@]}" -gt 0 ] || { echo "no lenses" >&2; exit 2; }
runner="${S1_RUN_CODEX:-$S1/bin/run_codex.sh}"
PAR="${PAR:-4}"
case "$PAR" in ''|*[!0-9]*|0) echo "PAR must be a positive integer" >&2; exit 2 ;; esac

case "${S1_PRIORITY_ORDER:-1}" in
  1) mapfile -t bundles < <(python3 "$S1/bin/priority.py" order "$rank") ;;
  0) mapfile -t bundles < <(
       find "$bdir" -maxdepth 1 -type f -name 'b*.md' -printf '%f\n' \
         | sed 's/\.md$//' | sort
     ) ;;
  *) echo "S1_PRIORITY_ORDER must be 0 or 1" >&2; exit 2 ;;
esac
run_ranked() {
  local i="$1" b="$2" a="$3"
  PROMPT_BASENAME="$b" PREFLIGHT_FORCE="$([ "$i" = 0 ] && echo 1 || echo 0)" \
    bash "$runner" hunt "$bdir" "$hdir/$a" "$a" || true
}
export -f run_ranked
export runner bdir hdir

{
  for i in "${!bundles[@]}"; do
    b="${bundles[$i]}"
    for a in "${agents[@]}"; do
      printf '%s\0%s\0%s\0' "$i" "$b" "$a"
    done
  done
} | xargs -0 -r -n 3 -P "$PAR" bash -c 'run_ranked "$@"' _
