#!/usr/bin/env bash
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
P="${PREP:-$(cd "$HERE/.." && pwd)}"
PREP="$P"; export PREP

KERNEL="${1:?the kernel (gcov|kasan|kcsan)}"
MODE=create
case "${2:-}" in
  "")       MODE=create ;;
  --check)  MODE=check ;;
  *) echo "usage: fixture.sh <gcov|kasan|kcsan> [--check]" >&2; exit 2 ;;
esac

LAB_JSON="${LAB_JSON:-$P/lab.json}"
LAB_KERNEL="$KERNEL" . "$P/probes/labssh.sh"

srv "true" >/dev/null 2>&1 \
  || { echo "!! cannot reach the $KERNEL worker ${LAB_WORKER:-0} server over ssh - the lab is not "\
"up. Run \`bash $P/vm/run-lab.sh up $KERNEL\` first" >&2; exit 4; }
cli "true" >/dev/null 2>&1 \
  || { echo "!! cannot reach the $KERNEL worker ${LAB_WORKER:-0} client over ssh" >&2
       exit 4; }

srv "test -e /proc/fs/nfsd/versions" >/dev/null 2>&1 \
  || { echo "!! the $KERNEL worker ${LAB_WORKER:-0} server has no /proc/fs/nfsd - nfsd did "\
"not come up (cloud-init is still running, or the modules were not unpacked)" >&2; exit 4; }
srv "sudo rpcinfo -p 127.0.0.1 2>/dev/null | grep -q nlockmgr" >/dev/null 2>&1 \
  || { echo "!! nlockmgr (lockd) is not registered on the $KERNEL worker ${LAB_WORKER:-0} "\
"server - every NLM harness would die in its transport" >&2; exit 4; }

WANT_ADDR="$(python3 - "$LAB_JSON" <<'PY'
import json, sys
t = json.load(open(sys.argv[1]))["topology"]
print(" ".join(t[k] for k in ("in_export", "in_export2", "out_of_export",
                              "in_export6", "out_of_export6") if t.get(k)))
PY
)" || { echo "fixture.sh: could not read the topology" >&2; exit 2; }
HAVE_ADDR="$(cli "ip -o addr show | awk '{print \$4}' | cut -d/ -f1" 2>/dev/null | tr -d '\r')"
MISS_ADDR=""
for a in $WANT_ADDR; do
  printf '%s\n' "$HAVE_ADDR" | grep -qxF "$a" || MISS_ADDR="$MISS_ADDR $a"
done
if [ -n "$MISS_ADDR" ]; then
  echo "!! the $KERNEL worker ${LAB_WORKER:-0} client does not have the declared addresses:$MISS_ADDR" >&2
  echo "   they are what the topology in lab.json declares. A harness that uses such an address" >&2
  echo "   dies at bind and every run becomes setup_failed. This happens when the cloud-init seed" >&2
  echo "   is stale - wipe the disk and provision it again" >&2
  exit 4
fi

read -r EPATH ENAMES < <(python3 - "$LAB_JSON" <<'PY'
import json, sys
e = json.load(open(sys.argv[1]))["export"]
fs = e.get("files") or {}
names = {v for v in fs.values() if isinstance(v, str) and v}
if e.get("file"):
    names.add(e["file"])
print(e.get("path") or "/srv/nfs", " ".join(sorted(names)) or "-")
PY
) || { echo "fixture.sh: could not read the export from lab.json" >&2; exit 2; }

if [ "$ENAMES" = "-" ]; then
  echo "fixture.sh: lab.json declares no export file - there is nothing to make"
  exit 0
fi

missing() {
  local out="" f
  for f in $ENAMES; do
    srv "test -f '$EPATH/$f'" >/dev/null 2>&1 || out="$out $f"
  done
  printf '%s' "${out# }"
  return 0
}

MISS="$(missing)"

if [ -n "$MISS" ] && [ "$MODE" = create ]; then
  echo "  $KERNEL: making the fixtures that are missing - $MISS"
  srv "sudo install -d -m 0777 -o root -g root '$EPATH'" >/dev/null 2>&1 \
    || { echo "  !! could not make $EPATH" >&2; exit 1; }
  for f in $MISS; do
    srv "sudo install -m 0644 -o nobody -g nogroup /dev/null '$EPATH/$f'" \
      >/dev/null 2>&1 || { echo "  !! could not make $EPATH/$f" >&2; exit 1; }
  done
  srv "sudo exportfs -ra" >/dev/null 2>&1 || true
  MISS="$(missing)"
fi

if [ -n "$MISS" ]; then
  echo "!! the $KERNEL server has no fixtures in $EPATH: $MISS" >&2
  echo "   (what export.file and export.files in lab.json declare)" >&2
  if [ "$MODE" = check ]; then
    echo "   every run would fail at setup. Run this first:" >&2
    echo "     bash $P/vm/fixture.sh $KERNEL" >&2
  fi
  exit 3
fi

if [ "$MODE" = check ]; then
  echo "  facility check - the fixtures are in $EPATH ($ENAMES)"
else
  echo "  $KERNEL: $EPATH has every fixture $ENAMES"
  srv "ls -la '$EPATH'" 2>/dev/null | sed 's/^/    /'
fi
exit 0
