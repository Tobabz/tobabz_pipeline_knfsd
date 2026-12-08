#!/usr/bin/env bash
set -uo pipefail
S4="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "$S4/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
export PREP
S2="${S2:-$ROOT/2_LLM_Harness_Seed_Generator}"
KERNEL="${KERNEL:-kasan}"
MODE="${1:?arm|read|clean}"
H="${2:?the harness JSON}"
W="${3:?the working file prefix}"
LAB_KERNEL="$KERNEL" LAB_KEY="$PREP/work/vm/lab_key" . "$PREP/probes/labssh.sh"
srv() { srv_in "$@"; }
K=/sys/kernel/debug/kmemleak
P="python3 $S2/bin/leak_oracle.py"
mkdir -p "$(dirname "$W")"
has_leak() { $P --has "$H" >/dev/null 2>&1; }



case "$MODE" in
arm)
  if has_leak; then
    srv "sudo bash -c 'echo clear > $K; cat $K'" </dev/null > "$W.leak.before.txt" || exit 1
    echo "  kmemleak clear (objects left $(grep -c '^unreferenced object' "$W.leak.before.txt" || true))"
  fi
  ;;
read)
  if has_leak; then
    sleep "${LEAK_WAIT:-7}"
    srv "sudo bash -c 'echo scan > $K; sleep 1; cat $K'" </dev/null \
      > "$W.leak.scan0.txt" 2>/dev/null || true
    sleep "${LEAK_GAP:-3}"
    srv "sudo bash -c 'echo scan > $K; sleep 1; cat $K'" </dev/null > "$W.leak.scan1.part" || exit 1
    mv "$W.leak.scan1.part" "$W.leak.scan1.txt"
    sleep "${LEAK_GAP:-3}"
    srv "sudo bash -c 'echo scan > $K; sleep 1; cat $K'" </dev/null > "$W.leak.scan2.part" || exit 1
    mv "$W.leak.scan2.part" "$W.leak.scan2.txt"
    echo "  kmemleak scan1 $(grep -c '^unreferenced object' "$W.leak.scan1.txt" || true) (diagnostic) ·" \
         "scan2 $(grep -c '^unreferenced object' "$W.leak.scan2.txt" || true) (verdict)"
  fi
  ;;
clean)
  echo "  leak observation needs no persistent attachment"
  ;;
*)
  echo "unknown mode: $MODE (arm|read|clean)" >&2
  exit 2;;
esac
