#!/usr/bin/env bash
set -uo pipefail

S1="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT_BIN="$(cd "$S1/../bin" && pwd)"
SOURCES_RULE="$S1/agents/sources.md"
MODEL="${MODEL:?MODEL is missing - give the codex model to use}"
CYBER="${CYBER:-}"
PAR="${PAR:-4}"
LABEL="${LABEL:-experiment}"

command -v codex >/dev/null 2>&1 || {
  echo "codex is not on the PATH. A non-login, non-interactive shell does not pick up ~/.local/bin" >&2
  echo "  the fix: wrap it in bash -lc, or put  PATH=\$HOME/.local/bin:\$PATH  in front" >&2
  exit 1
}

role="${1:?role: triage|hunt|form|merge_scan|merge_confirm|meta}"; pdir="${2:?prompt dir}"; odir="${3:?out dir}"
case "$role" in
  triage) effort=medium; agent=triage; limit="${4:-0}" ;;
  hunt)   effort=xhigh;  agent="${4:?agent: memory|lifetime|concurrency}"; limit="${5:-0}" ;;
  form)   effort=medium; agent=form;   limit="${4:-0}" ;;
  merge_scan) effort=medium; agent=merge_scan; limit="${4:-0}" ;;
  merge_confirm) effort=high; agent=merge_confirm; limit="${4:-0}" ;;
  relocate) effort=xhigh; agent=relocate; limit="${4:-0}" ;;
  meta) effort=xhigh; agent=meta; limit="${4:-0}" ;;
  *) echo "role is triage|hunt|form|merge_scan|merge_confirm|relocate|meta" >&2; exit 2 ;;
esac

work="$odir/.agent-$agent"
mkdir -p "$work" "$odir"
atomic_write() {
  local target="$1" tmp
  shift
  tmp="$(mktemp "${target}.tmp.XXXXXX")" || return 1
  if "$@" > "$tmp"; then
    mv -f -- "$tmp" "$target"
  else
    rm -f -- "$tmp"
    return 1
  fi
}
with_sources() {
  cat "$@" || return 1
  printf '\n'
  cat "$SOURCES_RULE"
}
case "$role" in
  triage) [ -s "${S1_TEMPLATE_DIR:-}/AGENTS.md" ] || {
          echo "the frozen triage AGENTS.md is missing (S1_TEMPLATE_DIR=${S1_TEMPLATE_DIR:-})" >&2
          exit 1; }
        atomic_write "$work/.policy.md" python3 "$S1/bin/oracle_policy.py" || {
          echo "cannot build the oracle policy (lab.json)" >&2; exit 1; }
        atomic_write "$work/AGENTS.md" with_sources "$S1_TEMPLATE_DIR/AGENTS.md" \
            "$work/.policy.md" || exit 1 ;;
  hunt) atomic_write "$work/.policy.md" python3 "$S1/bin/oracle_policy.py" || {
          echo "cannot build the oracle policy (lab.json)" >&2; exit 1; }
        atomic_write "$work/AGENTS.md" with_sources "$S1/agents/common.md" "$work/.policy.md" \
            "$S1/agents/$agent/AGENTS.md" || exit 1 ;;
  relocate) atomic_write "$work/AGENTS.md" with_sources \
              "$S1/agents/relocate/AGENTS.md" || exit 1 ;;
  meta) atomic_write "$work/AGENTS.md" with_sources \
          "$S1/agents/meta/AGENTS.md" || exit 1 ;;
  *)    atomic_write "$work/.policy.md" python3 "$S1/bin/oracle_policy.py" || {
          echo "cannot build the oracle policy (lab.json)" >&2; exit 1; }
        atomic_write "$work/AGENTS.md" with_sources "$S1/agents/$agent/AGENTS.md" \
            "$work/.policy.md" || exit 1 ;;
esac
schema="$S1/schemas/$role.json"
if [ "$role" = meta ]; then
  : "${META_ROUND_DIR:?META_ROUND_DIR is missing for the meta agent}"
  META_ROUND_DIR="$(cd "$META_ROUND_DIR" && pwd)" || exit 1
  [ -f "$META_ROUND_DIR/round.json" ] || {
    echo "META_ROUND_DIR is not one round directory: $META_ROUND_DIR" >&2; exit 1; }
  SRCDIR=""
else
  SRCDIR="$(cd "${KERNEL_SRC:-$S1/../0_Pipeline_Preparation/work/src/linux-7.4-rc4}" && pwd)"
fi

LABEL="$LABEL" python3 "$S1/bin/stamp_run.py" \
  --out "$odir" --stage "$role" --label "$LABEL" --in-dir "$pdir" \
  --model "$MODEL" --effort "$effort" --cyber "$CYBER" --agent "$agent" || exit 1

TRIES="${TRIES:-3}"
TMO="${TMO:-30m}"

fail_log="$odir/failures.jsonl"

one() {
  local p="$1" base out t rc err attempted=0 add_dirs=() call=()
  base="$(basename "$p" .md)"
  out="$odir/$base.json"
  [ -s "$out" ] && return 0
  [ -f "$odir/.stop" ] && { echo "  (x) $base - there is a stop mark ($(cat "$odir/.stop"))" >&2; return 1; }
  if ! python3 "$ROOT_BIN/llm_gate.py" check --at "$odir" --stage "s1_$agent"; then
    echo "  (x) $base - the round's LLM gate is closed (not calling)" >&2; return 1
  fi
  for t in $(seq 1 "$TRIES"); do
    attempted="$t"
    echo "$base" >> "$odir/.calls"
    if [ "$role" = meta ]; then add_dirs=("$META_ROUND_DIR")
    else add_dirs=("$SRCDIR"); fi
    call=(python3 "$ROOT_BIN/codex_call.py"
      --role "$role" --model "$MODEL" --effort "$effort" --work-dir "$work"
      --output "$out" --log "$odir/$base.log")
    [ -n "$CYBER" ] && call+=(--cyber "$CYBER")
    [ -n "$schema" ] && call+=(--output-schema "$schema")
    for _dir in "${add_dirs[@]}"; do call+=(--add-dir "$_dir"); done
    timeout "$TMO" "${call[@]}" < "$p"
    python3 "$ROOT_BIN/tokens.py" --ledger "${TOKENS:-$odir/tokens.jsonl}" \
      --log "$odir/$base.log" --stage "s1_$agent" --id "$base" \
      --audit "$odir/audit/$base.log.json" \
      --model "$MODEL" --effort "$effort" --try "$t" \
      --ok "$([ -s "$out" ] && echo 1 || echo 0)" \
      || echo "  warning: could not write the token ledger ($base try $t) - tokens.py failed" >&2
    if [ -s "$out" ]; then
      [ "$t" -gt 1 ] && echo "  ok   $base (${t} tries)" || echo "  ok   $base"
      if ! python3 "$ROOT_BIN/llm_gate.py" note ok --at "$odir" \
             --stage "s1_$agent" --id "$base" >/dev/null; then
        _gh="$(python3 "$ROOT_BIN/llm_gate.py" path --at "$odir")"
        echo "the round's LLM gate closed (limit) - $_gh" > "$odir/.stop"
        cp -f "$_gh" "$odir/HALT.json" 2>/dev/null || true
      fi
      return 0
    fi
    err=$(grep -h -m1 -E '^(ERROR|Error):' "$odir/$base.log.stderr" \
          "$odir/$base.log" 2>/dev/null | cut -c1-240)
    case "$err" in
      *input_too_large*|*"Input exceeds the maximum length"*) rc=input_too_large ;;
      *invalid_json_schema*|*"Invalid schema for response_format"*) rc=invalid_schema ;;
      *"flagged for possible cybersecurity risk"*) rc=cyber_filter ;;
      *"usage limit"*|*"usage_limit"*|*"purchase more credits"*) rc=usage_limit ;;
      *Reconnecting*|*"stream disconnected"*|*"connection"*|*"Connection"*|      *"Timed out"*|*timeout*|*"503"*|*"502"*|*"429"*) rc=connection ;;
      *) rc=other ;;
    esac
    turn_started=true
    case "$rc" in input_too_large|invalid_schema) turn_started=false ;; esac
    printf '{"prompt":"%s","agent":"%s","try":%d,"of":%d,"kind":"%s","turn_started":%s,"error":%s}\n' \
      "$base" "$agent" "$t" "$TRIES" "$rc" \
      "$turn_started" \
      "$(printf '%s' "${err:-unknown}" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
      >> "$fail_log"
    if ! python3 "$ROOT_BIN/llm_gate.py" note "$rc" --at "$odir" \
           --stage "s1_$agent" --id "$base" --err "${err:-}"; then
      _gh="$(python3 "$ROOT_BIN/llm_gate.py" path --at "$odir")"
      echo "the round's LLM gate closed ($rc) - $_gh" > "$odir/.stop"
      cp -f "$_gh" "$odir/HALT.json" 2>/dev/null || true
      break
    fi
    case "$rc" in input_too_large|invalid_schema) break ;; esac
    if [ "$t" -lt "$TRIES" ]; then
      if [ "$rc" = connection ]; then sleep $((t * 60)); else sleep $((t * 5)); fi
    fi
  done
  echo "  FAIL $base - ${attempted} of ${TRIES} tries failed ($rc). Log: $odir/$base.log"
  return 1
}
trap 'pkill -P $$ 2>/dev/null; kill -TERM -- "-$$" 2>/dev/null; exit 130' INT TERM HUP

export -f one
export odir work effort MODEL CYBER schema S1 TRIES fail_log agent SRCDIR TMO role
export META_ROUND_DIR
export ROOT_BIN TOKENS

if [ -n "${PROMPT_BASENAME:-}" ]; then
  prompts=("$pdir/$PROMPT_BASENAME.md")
  [ -f "${prompts[0]}" ] || { echo "no ranked prompt: ${prompts[0]}" >&2; exit 2; }
else
  mapfile -t prompts < <(ls "$pdir"/*.md 2>/dev/null | sort)
fi
[ "$limit" -gt 0 ] 2>/dev/null && prompts=("${prompts[@]:0:$limit}")
echo "$role / $agent / $effort / $MODEL - ${#prompts[@]} prompts, $PAR at a time"
if [ "${PREFLIGHT:-1}" = 1 ] \
    && { [ "${#prompts[@]}" -gt 1 ] || [ "${PREFLIGHT_FORCE:-0}" = 1 ]; } \
    && [ "$(find "$odir" -maxdepth 1 -name "*.json" ! -name run.json ! -name failures.jsonl 2>/dev/null | wc -l)" = 0 ]; then
  _p1="$(basename "${prompts[0]}" .md)"
  echo "-- preflight - running one $_p1 all the way through"
  _ok=1
  one "${prompts[0]}" || _ok=0
  if [ "$_ok" = 1 ] && [ -n "${PREFLIGHT_CMD:-}" ]; then
    $PREFLIGHT_CMD "$odir/$_p1.json" || _ok=0
  fi
  if [ "$_ok" = 0 ]; then
    echo "{\"at\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\", \"why\": \"preflight: the first one, $_p1, ended in a machine error - not starting the other ${#prompts[@]}\"}" > "$odir/HALT.json"
    echo "!! HALT — $odir/HALT.json" >&2
    exit 3
  fi
  echo "   preflight passed - starting the rest"
fi
printf '%s\n' "${prompts[@]}" | xargs -P "$PAR" -I{} bash -c 'one "$@"' _ {}
done_n=$(find "$odir" -maxdepth 1 -name '*.json' ! -name run.json ! -name failures.jsonl 2>/dev/null | wc -l)
echo "done: $done_n / ${#prompts[@]}"
if [ "$done_n" -lt "${#prompts[@]}" ]; then
  echo "!! $((${#prompts[@]} - done_n)) of ${#prompts[@]} failed even after ${TRIES} tries"
  [ -s "$fail_log" ] && echo "   recorded: $fail_log"
  exit 1
fi
