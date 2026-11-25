#!/usr/bin/env bash
set -uo pipefail
PREP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PREP
K="${1:-kasan}"
LAB_KERNEL="$K" LAB_KEY="$PREP/work/vm/lab_key" . "$PREP/probes/labssh.sh"
mkdir -p "$PREP/evidence"

SL="$PREP/evidence/slabcaches.$K.txt"
EI="$PREP/evidence/error_inject.$K.txt"

{
  echo "# the lab's slab caches (kernel $K) - measured $(date -Is)"
  echo "# <name> <object_size> <aliases>"
  echo "# object_size: used for failslab's space = nth x object_size (mm/failslab.c:46)"
  echo "# aliases != 0 means a merged cache - the kernel refuses a failslab write (mm/slub.c:9410)"
  srv_in 'sudo bash -c "
    for d in /sys/kernel/slab/*; do
      n=\$(basename \$d)
      case \$n in :*) continue;; esac
      os=\$(cat \$d/object_size 2>/dev/null || echo 0)
      al=\$(cat \$d/aliases 2>/dev/null || echo 0)
      echo \$n \$os \$al
    done | sort"' </dev/null
} > "$SL.new" && mv -f "$SL.new" "$SL"

{
  echo "# the kernel's ALLOW_ERROR_INJECTION list (kernel $K) - measured $(date -Is)"
  echo '# `<function> <kind>`, in the order the kernel prints them (lib/error-inject.c:201 -'
  echo '#   seq_printf(m, "%ps	%s", start_addr, error_type_string(etype))).'
  echo '# column 1 is the function and column 2 the kind (ERRNO, NULL, TRUE, FALSE). Reading'
  echo '# column 2 once made the list two rows long, and sound specifications were refused.'
  echo '# Only an ERRNO function takes a negative return value (the kernel checks it in fail_function).'
  echo "# an inject oracle's target has to be in this list or in the slab cache list above."
  srv_in 'sudo awk "NR>0 {print \$1, \$2}" /sys/kernel/debug/error_injection/list 2>/dev/null | sort -u' </dev/null
} > "$EI.new" && mv -f "$EI.new" "$EI"

echo "  $(grep -vc '^#' "$SL") slab caches -> $SL"
echo "    $(awk '!/^#/ && $3+0 != 0' "$SL" | wc -l) merged caches (failslab cannot be set on those)"
echo "  $(grep -vc '^#' "$EI") injection points -> $EI"
grep -vE "^#" "$EI" | grep -E "^(nfs|svc|rpc|xdr|lockd|nlm|vfs|file|lock|should)" \
  | tr '\n' ' ' | cut -c1-300
echo
