#!/usr/bin/env bash
set -uo pipefail
S2="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT_BIN="$(cd "$S2/../bin" && pwd)"
SOURCES_RULE="$S2/../1_LLM_With_Static_Analyzer/agents/sources.md"
MODEL="${MODEL:?MODEL is missing - give the codex model to use}"
EFFORT="${EFFORT:-xhigh}"
CYBER="${CYBER:-}"
PAR="${PAR:-4}"
TRIES="${TRIES:-3}"
TMO="${TMO:-30m}"
command -v codex >/dev/null 2>&1 || {
  echo "codex is not on the PATH. A non-login, non-interactive shell does not pick up ~/.local/bin" >&2
  echo "  the fix: wrap it in bash -lc, or put  PATH=\$HOME/.local/bin:\$PATH  in front" >&2
  exit 1
}

pdir="${1:?the prompt directory}"; odir="${2:?the output directory}"
work="$odir/.agent"
mkdir -p "$work" "$odir"
{
  cat "${AGENTS_MD:-$S2/agents/gen/AGENTS.md}"
  printf '\n'
  cat "$SOURCES_RULE"
} > "$work/AGENTS.md"
schema="${SCHEMA:-$S2/schemas/gen.json}"
STAGE="${STAGE:-s2_gen}"
CODEX_SRC="${CODEX_SRC:-$S2/../0_Pipeline_Preparation/work/src/linux-7.4-rc4}"
fail_log="$odir/failures.jsonl"
one() {
  local p="$1" base out t rc err call=()
  base="$(basename "$p" .md)"
  out="$odir/$base.json"
  [ -s "$out" ] && return 0
  [ -f "$odir/.stop" ] && { echo "  (x) $base - there is a stop mark ($(cat "$odir/.stop"))" >&2; return 1; }
  if ! python3 "$ROOT_BIN/llm_gate.py" check --at "$odir" --stage "$STAGE"; then
    echo "  (x) $base - the round's LLM gate is closed (not calling)" >&2; return 1
  fi
  if [ -f "$odir/$base.timeout_exhausted" ]; then
    echo "  (x) $base - every step was cut at its limit in this measurement (the original, the shortened and the lowered effort). Not calling again" >&2
    return 1
  fi
  local use="$p" trimmed=0 t0 t1 secs pb
  for t in $(seq 1 "$TRIES"); do
    pb=$(wc -c <"$use")
    t0=$(date +%s)
    call=(python3 "$ROOT_BIN/codex_call.py"
      --role "$STAGE" --model "$MODEL" --effort "$EFFORT" --work-dir "$work"
      --add-dir "$CODEX_SRC"
      --output-schema "$schema" --output "$out" --log "$odir/$base.log")
    [ -n "$CYBER" ] && call+=(--cyber "$CYBER")
    timeout "$TMO" "${call[@]}" < "$use"
    tmo_rc=$?
    echo "$base" >> "$odir/.calls"
    t1=$(date +%s); secs=$((t1 - t0))
    python3 "$ROOT_BIN/tokens.py" --ledger "${TOKENS:-$odir/tokens.jsonl}" \
      --log "$odir/$base.log" --stage "$STAGE" --id "$base" \
      --audit "$odir/audit/$base.log.json" \
      --model "$MODEL" --effort "$EFFORT" --try "$t" \
      --ok "$([ -s "$out" ] && echo 1 || echo 0)" \
      --seconds "$secs" --prompt-bytes "$pb" \
      || echo "  warning: could not write the token ledger ($base try $t) - tokens.py failed" >&2
    mkdir -p "$odir/call"
    printf '{"effort":"%s","try":%d,"seconds":%d,"prompt_bytes":%d,"trimmed":%d,"model":"%s"}\n' \
      "$EFFORT" "$t" "$secs" "$pb" "$trimmed" "$MODEL" > "$odir/call/$base.json"
    if [ -s "$out" ] && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$out" 2>/dev/null; then
      [ "$t" -gt 1 ] && echo "  ok   $base (${t} times)" || echo "  ok   $base"
      if ! python3 "$ROOT_BIN/llm_gate.py" note ok --at "$odir" \
             --stage "$STAGE" --id "$base" >/dev/null; then
        _gh="$(python3 "$ROOT_BIN/llm_gate.py" path --at "$odir")"
        echo "the round's LLM gate closed (limit) - $_gh" > "$odir/.stop"
        cp -f "$_gh" "$odir/HALT.json" 2>/dev/null || true
      fi
      return 0
    fi
    err=$(grep -h -m1 -E '^(ERROR|Error):' "$odir/$base.log.stderr" \
          "$odir/$base.log" 2>/dev/null | cut -c1-200)
    case "$err" in
      *"flagged for possible cybersecurity risk"*) rc=cyber_filter ;;
      *"usage limit"*|*"usage_limit"*|*"purchase more credits"*) rc=usage_limit ;;
      *Reconnecting*|*"stream disconnected"*|*"connection"*|*"Connection"*|      *"Timed out"*|*timeout*|*"503"*|*"502"*|*"429"*) rc=connection ;;
      *) rc=other ;;
    esac
    if [ "$tmo_rc" = 124 ]; then
      rc=timeout
      err="the call was cut at TMO=$TMO (timeout 124). The network did not drop - if the prompt is large or the effort high, raise TMO or lower the effort"
    fi
    if [ -s "$out" ]; then
      rc=bad_json
      err="${err:-the output does not parse as JSON ($(wc -c <"$out") bytes)}"
      mv "$out" "$out.bad.$t"
    fi
    printf '{"prompt":"%s","try":%d,"of":%d,"kind":"%s","seconds":%d,"prompt_bytes":%d,"effort":"%s","error":%s}\n' \
      "$base" "$t" "$TRIES" "$rc" "$secs" "$pb" "$EFFORT" \
      "$(printf '%s' "${err:-unknown}" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
      >> "$fail_log"
    if ! python3 "$ROOT_BIN/llm_gate.py" note "$rc" --at "$odir" \
           --stage "$STAGE" --id "$base" --err "${err:-}"; then
      _gh="$(python3 "$ROOT_BIN/llm_gate.py" path --at "$odir")"
      echo "the round's LLM gate closed ($rc) - $_gh" > "$odir/.stop"
      cp -f "$_gh" "$odir/HALT.json" 2>/dev/null || true
      break
    fi
    if [ "$t" -lt "$TRIES" ]; then
      if [ "$rc" = connection ]; then sleep $((t * 60)); else sleep $((t * 5)); fi
      if [ "$rc" = timeout ] && [ "$trimmed" = 0 ]; then
        if python3 "$S2/bin/trim_prompt.py" "$use" "$odir/$base.trim.md" \
             --drop-one >&2; then
          use="$odir/$base.trim.md"
          echo "  v $base - it was cut. Calling again with the prompt stripped of context unrelated to the diagnosis ($(wc -c <"$use") bytes)" >&2
        else
          echo "  · $base - there is no section that can be taken out (effort is next)" >&2
        fi
        trimmed=1
      elif [ "$rc" = timeout ] && [ "$t" -ge 2 ]; then
        case "$EFFORT" in
          xhigh) EFFORT=high ;; high) EFFORT=medium ;; medium) EFFORT=low ;;
          *) EFFORT="$EFFORT" ;;
        esac
        echo "  v $base - cut twice. Calling again with the effort lowered to $EFFORT" >&2
      fi
    fi
  done
  if [ "$rc" = timeout ]; then
    date -u +%Y-%m-%dT%H:%M:%SZ > "$odir/$base.timeout_exhausted"
    echo "  !! $base - all ${TRIES} tries were cut at the limit. Not calling again in this measurement ($odir/$base.timeout_exhausted)" >&2
  fi
  echo "  FAIL $base - ${TRIES} tries failed ($rc). Log: $odir/$base.log"
  return 1
}
export -f one
export odir work MODEL EFFORT CYBER schema S2 TRIES TMO fail_log STAGE SRC_FOR_S2 CODEX_SRC
export ROOT_BIN TOKENS
mapfile -t prompts < <(ls "$pdir"/*.md 2>/dev/null | sort)
echo "gen / $EFFORT / $MODEL - ${#prompts[@]} prompts, $PAR at a time"
if [ "${PREFLIGHT:-1}" = 1 ] && [ "${#prompts[@]}" -gt 1 ]    && [ "$(find "$odir" -maxdepth 1 -name '*.json' ! -name run.json 2>/dev/null | wc -l)" = 0 ]; then
  echo "-- preflight - calling one $(basename "${prompts[0]}" .md) and running it through the schema, the assembly and the static checks"
  if ! one "${prompts[0]}"; then
    printf '{"at":"%s","why":"preflight: the first call gave no answer (%s). It is a machine error, so the other %s are not started"}
'       "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(basename "${prompts[0]}" .md)" "${#prompts[@]}"       > "$odir/HALT.json"
    echo "!! HALT — $odir/HALT.json" >&2; exit 3
  fi
  if [ -n "${PREFLIGHT_CMD:-}" ]; then
    _pb="$(basename "${prompts[0]}" .md)"
    if ! $PREFLIGHT_CMD "$odir/$_pb.json"; then
      printf '{"at":"%s","why":"preflight: the first answer (%s) died of a **machine error** in the assembly or static checks. The other %s are not started"}
'         "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$_pb" "${#prompts[@]}" > "$odir/HALT.json"
      echo "!! HALT — $odir/HALT.json" >&2; exit 3
    fi
  fi
  echo "   preflight passed - starting the rest"
fi
printf '%s\n' "${prompts[@]}" | xargs -P "$PAR" -I{} bash -c 'one "$@"' _ {}
done_n=$(find "$odir" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l)
echo "done: $done_n / ${#prompts[@]}"
[ "$done_n" -lt "${#prompts[@]}" ] && exit 1
exit 0
