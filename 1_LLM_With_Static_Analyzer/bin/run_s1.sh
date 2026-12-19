#!/usr/bin/env bash
set -uo pipefail

S1="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:?the output directory}"; sel="${2:?the selection (a list of paths, or --bypass/--gate/--e3)}"
label="${3:-experiment}"
PAR="${PAR:-4}"
if [ "$sel" = "-" ]; then SEL=()
elif [[ "$sel" == --* ]]; then read -r -a SEL <<< "$sel"
else SEL=(--only "$sel"); fi
RECHECK="${RECHECK:-$out/../recheck_bundles.jsonl}"
_PD="${S1_PROMPTS:-$out/triage_prompts}"
RECHECK_SNAP="${RECHECK_SNAP:-$_PD/recheck.snapshot.jsonl}"
if [ -f "$RECHECK" ] && [ ! -f "$RECHECK_SNAP" ]; then
  mkdir -p "$_PD" && cp "$RECHECK" "$RECHECK_SNAP" \
    && echo "   took one snapshot of recheck -> $RECHECK_SNAP"
fi
if [ -f "$RECHECK_SNAP" ]; then
  SEL+=(--recheck "$RECHECK_SNAP")
  echo " putting the $(wc -l < "$RECHECK_SNAP") in-scope background rows into the stage-1 input "\
       "(a copy taken when the run started - the input does not change if S4 writes that file again afterwards)"
fi
read -r -a AG <<< "${AGENTS:-memory lifetime concurrency}"

PDIR="${S1_PROMPTS:-$out/triage_prompts}"
TDIR="${S1_TRIAGE:-$out/triage}"
BDIR="${S1_BUNDLES:-$out/bundles}"
HDIR="${S1_HUNT:-$out/hunt}"

say() { printf '\n\033[1m── %s\033[0m\n' "$*"; }
die() { printf '\n!! %s\n' "$*" >&2; exit 1; }

mkdir -p "$out" "$out/.done"
if [ -n "$(ls -A "$out" 2>/dev/null | grep -v '^\.done$' || true)" ]; then
  echo "   (resuming) $out already has output - running only the stages that did not finish"
fi
step_done() { [ -e "$out/.done/$1" ]; }
mark_done()  { : > "$out/.done/$1"; }

# A live call shows up either as the old run_codex.sh wrapper or, after its
# `exec`, as `python -m langorch codex <role> ...` (the LangChain runtime).
_prev=$(ps -eo pid,args 2>/dev/null \
        | grep -E "(run_codex\.sh|langorch codex) (triage|hunt|form) .*$out/" | grep -v grep \
        | awk '{print $1}' | tr '\n' ' ')
_orph=$(ps -eo pid,ppid,args 2>/dev/null \
        | awk '$2==1 && /xargs -P/ {print $1}' | tr '\n' ' ')
if [ -n "${_prev// /}" ] || [ -n "${_orph// /}" ]; then
  die "the call debt of the previous run is still there - run_codex [$_prev] · orphan xargs [$_orph].
   Starting now would call the same bundle twice and double the concurrent calls (measured).
   Stop them and run again:  kill $_prev $_orph
   (an orphan xargs has no parent, so kill it by pid. The LLM call under it dies separately)"
fi

say "0. the assembler's provenance"
python3 "$S1/bin/provenance.py" | tee "$out/builder.txt"

if [ -s "$out/triage_prompts/facts_hash.json" ] && [ -d "$TDIR" ]; then
  _stale="$TDIR/.stale-$(date -u +%Y%m%dT%H%M%SZ)"
  _n=0
  while read -r _rel; do
    case "$_rel" in ''|'#'*) continue;; esac
    _o="$TDIR/$(printf '%s' "$_rel" | sed 's|/|__|g').json"
    [ -f "$_o" ] || continue
    mkdir -p "$_stale"; mv -f "$_o" "$_stale/" && _n=$((_n + 1))
  done < <(python3 "$S1/bin/bundle.py" stale "$PDIR" "${SEL[@]}" 2>/dev/null)
  [ "$_n" = 0 ] \
    && echo " no file whose facts changed - using the stage-1 output as it is" \
    || echo " put aside the stage-1 output of the ${_n} files whose facts changed (using the rest as they are)"
fi

say "1. the stage-1 prompts"
python3 "$S1/bin/bundle.py" triage-prompts "$PDIR" \
  "${SEL[@]}" --label "$label" || die "could not generate the prompts"

if [ -n "${S1_REUSE_FROM:-}" ]; then
  say "1b. reusing the stage-1 output (provenance per file)"
  python3 "$S1/bin/bundle.py" reuse --prompts "$PDIR" \
    --old-prompts "${S1_REUSE_PROMPTS:-$out/triage_prompts}" \
    --src "$S1_REUSE_FROM" --to "$TDIR" \
    ${S1_REUSE_EXCLUDE:+--exclude-dir "$S1_REUSE_EXCLUDE"} \
    || die "the stage-1 reuse failed"
  python3 "$S1/bin/verify.py" reuse "$TDIR" || die "the reuse check failed (the hashes differ)"
fi

say "2. running stage 1 (medium)"
LABEL="$label" PAR="$PAR" bash "$S1/bin/run_codex.sh" \
  triage "$PDIR" "$TDIR" || die "stage 1 failed"

say "3. the stage-1 checks"
python3 "$S1/bin/verify.py" triage "$TDIR" || die "the stage-1 checks failed"
python3 "$S1/bin/bundle.py" stats "$TDIR"

say "4. assembling the bundles"
python3 "$S1/bin/bundle.py" build "$TDIR" "$BDIR" --label "$label" \
  || die "the assembly failed"
python3 "$S1/bin/verify.py" bundles "$BDIR/bundles.jsonl" || die "the bundle checks failed"
python3 "$S1/bin/verify.py" pool "$BDIR" || die "the bundles were caught by the pool ingest check"

if [ -n "${S1_REUSE_HUNT_FROM:-}" ] && [ -n "${S1_REUSE_BUNDLES:-}" ]; then
  say "4b. reusing the lens output (paired on the bundle hash)"
  for a in "${AG[@]}"; do
    python3 "$S1/bin/bundle.py" reuse-hunt --bundles "$BDIR" \
      --old-bundles "$S1_REUSE_BUNDLES" \
      --src "$S1_REUSE_HUNT_FROM/$a" --to "$HDIR/$a" || die "the lens reuse failed"
    python3 "$S1/bin/verify.py" reuse "$HDIR/$a" || die "the lens reuse check failed"
  done
fi

say "5. running stage 2 (xhigh x ${#AG[@]} kinds, in parallel)"
# Every lens is its own LangGraph fan-out; start all of them at once so the
# lenses run in parallel.  Each lens is capped at PAR (max_concurrency), so S1
# can have up to ${#AG[@]} x PAR hunt calls in flight.
_hpids=()
for a in "${AG[@]}"; do
  LABEL="$label" PAR="$PAR" bash "$S1/bin/run_codex.sh" \
    hunt "$BDIR" "$HDIR/$a" "$a" &
  _hpids+=("$!")
done
for _p in "${_hpids[@]}"; do
  wait "$_p" || true
done

say "5b. stage-2 coverage - is there a result for every bundle x agent"
python3 - "$out" "${AG[*]}" <<'PYEOF' || die "the stage-2 coverage fell short"
import collections, json, pathlib, sys
out = pathlib.Path(sys.argv[1]); ags = sys.argv[2].split()
bundles = sorted(p.stem for p in (out / "bundles").glob("b*.md"))
missing = []
att = collections.Counter()
lost = collections.Counter()
per_agent = collections.Counter()
for a in ags:
    d = out / "hunt" / a
    fl = d / "failures.jsonl"
    rows = [json.loads(l) for l in fl.open()] if fl.exists() else []
    last = {}
    for r in rows:
        att[r.get("kind") or "other"] += 1
        last[r["prompt"]] = r.get("kind") or "other"
    for b in bundles:
        if not (d / f"{b}.json").exists():
            missing.append((a, b, last.get(b)))
            per_agent[a] += 1
            lost[last.get(b) or "not recorded"] += 1
tot = len(bundles) * len(ags)
calls = tot - len(missing) + sum(att.values())
pct = lambda k, n: f"{100*k/max(n,1):.1f}%"
print(f"  expected {tot} (bundles {len(bundles)} x lenses {len(ags)}), "
      f"missing {len(missing)} {pct(len(missing), tot)}")
if att:
    print(f"  {sum(att.values())} failed tries out of {calls} calls: {dict(att)}")
    print(f"    refused by the security filter {att['cyber_filter']} / {calls} = "
          f"{pct(att['cyber_filter'], calls)}  (including the ones a retry saved)")
if missing:
    print(f"  the reasons for the {len(missing)} bundle x lens lost for good: {dict(lost)}")
    print(f"    of those, the security filter {lost['cyber_filter']} = "
          f"{pct(lost['cyber_filter'], tot)} of coverage lost")
    print(f"  missing per lens {dict(per_agent)}")
for a, b, how in missing[:20]:
    print(f"    {a}/{b}  {how or 'not recorded'}")
if len(missing) > 20:
    print(f"    ... and {len(missing)-20} more")
unrec = [m for m in missing if not m[2]]
if unrec:
    print(f"  !! {len(unrec)} missing with nothing recorded - that is a silent loss")
    raise SystemExit(1)
import os as _os
cap = float(_os.environ.get("MAX_OTHER_PCT", "0"))
n_other = sum(v for k, v in lost.items() if k != "cyber_filter")
if tot and 100.0 * n_other / tot > cap:
    print(f"  !! what was lost for a reason other than the security filter is {n_other}/{tot} = "
          f"{pct(n_other, tot)}, over the {cap}% limit - treating it as a failure.")
    print("     the output of such a round is not 'nothing came out', it is 'it could not run'.")
    print("     check the state of codex and run the same command again - it carries on.")
    print("     if it is intended, raise MAX_OTHER_PCT.")
    raise SystemExit(1)
if missing:
    print("  missing with something recorded passes - that bundle x lens stays 'not looked at'")
raise SystemExit(0)
PYEOF

say "6. the stage-2 checks"
bad=0
for a in "${AG[@]}"; do
  echo "  [$a]"
  python3 "$S1/bin/verify.py" hunt "$HDIR/$a" | sed 's/^/    /'
  [ "${PIPESTATUS[0]}" -eq 0 ] || bad=1
done
[ "$bad" -eq 0 ] || die "the stage-2 checks have a blocking item"

say "7. pool ingest + the machine verdicts"
args=(); for a in "${AG[@]}"; do args+=("$HDIR/$a"); done
if step_done ingest; then
  echo "  (resuming) the ingest and machine verdicts are already done - skipping"
else
  python3 "$S1/bin/pool.py" --pool "$out/pool" ingest "${args[@]}" || die "the ingest failed"
  python3 "$S1/bin/pool.py" --pool "$out/pool" recheck || die "the machine verdicts failed"
  mark_done ingest
fi
python3 "$S1/bin/pool.py" --pool "$out/pool" fold || die "fold failed"

say "8. folding + the ranked queue"
python3 "$S1/bin/pool.py" --pool "$out/pool" fold || die "fold failed"
before=$(md5sum "$out/pool/candidates.jsonl" | cut -d' ' -f1)
python3 "$S1/bin/pool.py" --pool "$out/pool" fold >/dev/null
after=$(md5sum "$out/pool/candidates.jsonl" | cut -d' ' -f1)
[ "$before" = "$after" ] || die "fold is not idempotent"
echo "  fold is idempotent ($before)"
python3 "$S1/bin/pool.py" --pool "$out/pool" export || die "the ranked queue failed"
python3 "$S1/bin/verify.py" pool --pool "$out/pool" "$BDIR" \
  || die "the queue has two rows with the same dedup_key"

say "11. where things stand"
python3 "$S1/bin/pool.py" --pool "$out/pool" status

say "12. did the assembler change midway"
python3 "$S1/bin/provenance.py" > "$out/builder_after.txt"
if diff -q "$out/builder.txt" "$out/builder_after.txt" >/dev/null; then
  echo "  the same - this run passed in one go"
else
  echo "!! the assembler changed during the run. This run is not clean"
  diff "$out/builder.txt" "$out/builder_after.txt"
  exit 1
fi
