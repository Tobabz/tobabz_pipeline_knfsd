#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"

NAME="${1:?usage: 01_config.sh <build-name> <config-file> [gcov|plain]}"
CFG="${2:?}"
MODE="${3:-plain}"
O=$WORK/build/$NAME
REC=$PREP/evidence/config-$NAME
mkdir -p "$O" "$REC"
[ -f "$CFG" ] || die "no config: $CFG"

log "input config: $CFG"
cp "$CFG" "$O/.config"
cp "$CFG" "$REC/input.config"
sha256sum "$CFG" > "$REC/input.config.sha256"

log "turning off options that break instrumentation or the build"
"$SRC/scripts/config" --file "$O/.config" \
  -d KASAN -d KCSAN -d KMSAN -d UBSAN -d KCOV \
  -d LTO_CLANG -d LTO_CLANG_THIN -d LTO_CLANG_FULL -d CFI_CLANG \
  -d DEBUG_INFO_BTF -d DEBUG_INFO_BTF_MODULES \
  -d MODULE_SIG -d MODULE_SIG_ALL -d SECURITY_LOCKDOWN_LSM \
  -d MODVERSIONS -d GENDWARFKSYMS -d EXTENDED_MODVERSIONS -d BASIC_MODVERSIONS \
  -d SYSTEM_TRUSTED_KEYS -d SYSTEM_REVOCATION_KEYS \
  --set-str SYSTEM_TRUSTED_KEYS "" --set-str SYSTEM_REVOCATION_KEYS "" \
  >/dev/null 2>&1
if [ "$MODE" = gcov ]; then
  log "turning gcov on (for measurement)"
  "$SRC/scripts/config" --file "$O/.config" -e DEBUG_FS -e GCOV_KERNEL -e GCOV_PROFILE_ALL >/dev/null 2>&1
else
  "$SRC/scripts/config" --file "$O/.config" -d GCOV_KERNEL -d GCOV_PROFILE_ALL >/dev/null 2>&1
fi

log "olddefconfig (clang)"
"${KMAKE[@]}" O="$O" olddefconfig > "$REC/olddefconfig.log" 2>&1 || { tail -20 "$REC/olddefconfig.log"; die "olddefconfig"; }
cp "$O/.config" "$REC/result.config"

if [ "$MODE" = gcov ]; then
  for sym in GCOV_KERNEL GCOV_PROFILE_ALL DEBUG_FS; do
    grep -q "^CONFIG_$sym=y" "$O/.config" \
      || die "CONFIG_$sym is not =y (olddefconfig put it back) - built like this there is no instrumentation"
  done
  log "instrumentation check: GCOV_KERNEL=y GCOV_PROFILE_ALL=y DEBUG_FS=y"
fi

log "recording the difference"
norm() { grep -E '^(CONFIG_[A-Z0-9_]+=|# CONFIG_[A-Z0-9_]+ is not set)' "$1" \
         | sed -E 's/^# (CONFIG_[A-Z0-9_]+) is not set/\1=n/' | sort; }
_t=$(mktemp -d) || die "cannot make a temporary directory"
trap 'rm -rf "$_t"' EXIT
norm "$REC/input.config"  > "$_t/c-in.txt"
norm "$REC/result.config" > "$_t/c-out.txt"
comm -13 "$_t/c-in.txt" "$_t/c-out.txt" > "$REC/changed-or-new.txt"
comm -23 "$_t/c-in.txt" "$_t/c-out.txt" > "$REC/removed.txt"
cut -d= -f1 "$_t/c-in.txt"  | sort -u > "$_t/k-in.txt"
cut -d= -f1 "$_t/c-out.txt" | sort -u > "$_t/k-out.txt"
comm -13 "$_t/k-in.txt" "$_t/k-out.txt" > "$REC/new-symbols.txt"
echo "  changed or new: $(wc -l < "$REC/changed-or-new.txt")  (of those, new symbols $(wc -l < "$REC/new-symbols.txt"))"

log "final values of the NFS options"
grep -E '^(CONFIG_(NFSD|NFS_|NFS4|SUNRPC|LOCKD|RPCSEC|EXPORTFS|TLS|NET_HANDSHAKE|GRACE_PERIOD|CC_HAS_NAMED_AS|USE_X86_SEG)[A-Z0-9_]*=)' "$O/.config" \
  | tee "$REC/nfs-symbols.txt"
grep -qE "^CONFIG_(CC_HAS_NAMED_AS|USE_X86_SEG_SUPPORT)=y" "$O/.config" \
  && { echo "!! named-as got turned on - CodeQL extraction breaks"; exit 1; } || true
log "done: $O/.config  (record: $REC)"
