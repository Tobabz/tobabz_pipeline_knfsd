#!/usr/bin/env bash
set -uo pipefail
ans="${1:?the answer JSON}"
S2="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="${SRC_FOR_S2:-}"
[ -f "$ans" ] || { echo "  !! preflight: there is no answer ($ans)" >&2; exit 2; }
[ -n "$src" ] && [ -f "$src" ] || { echo "  !! preflight: SRC_FOR_S2 is missing ($src)" >&2; exit 2; }
cid="$(basename "$ans" .json)"
d="$(mktemp -d /tmp/pfb.XXXXXX)"
mkdir -p "$d/gen" "$d/root"
cp "$ans" "$d/gen/$cid.json"
log="$d/build.log"
python3 "$S2/bin/build_harness.py" "$src" "$d/gen" "$d/root" > "$log" 2>&1
rec="$d/root/out/build/$cid.json"
if [ -f "$d/root/harness/$cid.json" ]; then
  echo "  preflight: a harness came out ($cid)"
  rm -rf "$d"; exit 0
fi
if [ -f "$rec" ]; then
  why="$(python3 -c 'import json,sys;print((json.load(open(sys.argv[1])) or {}).get("why") or "")' "$rec" 2>/dev/null || echo "")"
  case "$why" in
    "Bad: "*|*"checks: "*|*XdrError*|"SpecError"*)
      echo "  preflight: it is a static refusal - the problem is in the answer, so this is a normal result ($why)" | cut -c1-200
      rm -rf "$d"; exit 0 ;;
    *)
      echo "  !! preflight: the assembly died of a **machine error**: $why" >&2
      tail -5 "$log" >&2
      exit 2 ;;
  esac
fi
if grep -q "held back" "$log" 2>/dev/null; then
  echo "  preflight: it is held back (no oracle) - a normal result"
  rm -rf "$d"; exit 0
fi
echo "  !! preflight: the assembly left no record - treating it as a machine error" >&2
tail -10 "$log" >&2
exit 2
