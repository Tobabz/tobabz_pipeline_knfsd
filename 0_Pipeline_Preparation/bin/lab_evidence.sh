#!/usr/bin/env bash
set -uo pipefail
PREP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PREP
K="${1:-kasan}"
LAB_KERNEL="$K" LAB_KEY="$PREP/work/vm/lab_key" . "$PREP/probes/labssh.sh"
mkdir -p "$PREP/evidence"

SL="$PREP/evidence/slabcaches.$K.txt"

{
  echo "# the lab's slab caches (kernel $K) - measured $(date -Is)"
  echo "# <name> <object_size> <aliases>"
  echo "# aliases records whether the cache is merged"
  srv_in 'sudo bash -c "
    for d in /sys/kernel/slab/*; do
      n=\$(basename \$d)
      case \$n in :*) continue;; esac
      os=\$(cat \$d/object_size 2>/dev/null || echo 0)
      al=\$(cat \$d/aliases 2>/dev/null || echo 0)
      echo \$n \$os \$al
    done | sort"' </dev/null
} > "$SL.new" && mv -f "$SL.new" "$SL"

echo "  $(grep -vc '^#' "$SL") slab caches -> $SL"
echo "    $(awk '!/^#/ && $3+0 != 0' "$SL" | wc -l) merged caches"
echo
