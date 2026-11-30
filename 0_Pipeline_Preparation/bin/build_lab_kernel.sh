#!/usr/bin/env bash
set -uo pipefail
PREP="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$PREP/work"
SRC="${KERNEL_SRC:-$W/src/linux-7.4-rc4}"
K="${1:?kernel name (gcov)}"
case "$K" in
  gcov) ;;
  kasan|kcsan|kmsan)
    echo "!! build $K with 2_LLM_Harness_Seed_Generator/bin/build_kernel.sh $K" >&2
    echo "   (lab.json is the single source for which oracles a lab carries)" >&2
    exit 2 ;;
  *) echo "!! the only kernel this builds is gcov" >&2; exit 2 ;;
esac
shift || true
FROM=""
JOBS="${JOBS:-$(nproc)}"
while [ $# -gt 0 ]; do
  case "$1" in
    --from) FROM="${2:?}"; shift 2;;
    --jobs) JOBS="${2:?}"; shift 2;;
    *) echo "unknown argument: $1" >&2; exit 2;;
  esac
done
O="$W/build/$K"
MODROOT="$W/modroot-$K"
TAR="$W/vm/modules-$K.tar.gz"
LOG="$W/build/$K-rebuild.log"
MK=(make -C "$SRC" O="$O" CC=clang HOSTCC=clang LLVM_IAS=1)

delta() {
  case "$1" in
    kasan) echo "-e FAULT_INJECTION -e FAIL_FUNCTION -e FAILSLAB
                 -e FAULT_INJECTION_DEBUG_FS -e FUNCTION_ERROR_INJECTION
                 -e BPF_KPROBE_OVERRIDE -e DEBUG_FS" ;;
    kcsan) echo "-e KCSAN -d KASAN -d KMSAN -d GCOV_KERNEL" ;;
    gcov)  echo "-e GCOV_KERNEL -e GCOV_PROFILE_ALL -d KASAN -d KCSAN -d KMSAN" ;;
    kmsan) echo "-d KASAN -d KASAN_GENERIC -d KASAN_SW_TAGS -d KCSAN
                 -d GCOV_KERNEL -d GCOV_PROFILE_ALL -d KFENCE
                 -d FAULT_INJECTION -d FAIL_FUNCTION -d FAILSLAB
                 -d FAULT_INJECTION_DEBUG_FS
                 -e DEBUG_KERNEL -e KMSAN -e KMSAN_CHECK_PARAM_RETVAL
                 -d INIT_STACK_ALL_ZERO -d INIT_STACK_ALL_PATTERN
                 -e INIT_STACK_NONE -e DEBUG_FS
                 -d KEXEC_HANDOVER
                 -d DEBUG_KMEMLEAK -d DEBUG_KMEMLEAK_AUTO_SCAN" ;;
    *) echo "" ;;
  esac
}

[ -d "$SRC" ] || { echo "no kernel source: $SRC" >&2; exit 2; }
mkdir -p "$W/build" "$W/vm"
if [ ! -f "$O/.config" ]; then
  [ -n "$FROM" ] || { echo "$O/.config is missing - give a base with --from <kernel>" >&2; exit 2; }
  [ -f "$W/build/$FROM/.config" ] || { echo "no base: $W/build/$FROM/.config" >&2; exit 2; }
  mkdir -p "$O"
  cp "$W/build/$FROM/.config" "$O/.config"
  echo "-- building $K on top of $FROM's .config"
fi

cp -f "$O/.config" "$O/.config.before" 2>/dev/null || true
for f in "$O/arch/x86/boot/bzImage" "$TAR"; do
  [ -f "$f" ] && cp -f "$f" "$f.prev" && echo "  copy to fall back to: $f.prev"
done

D="$(delta "$K")"
if [ -n "${D// }" ]; then
  echo "-- config delta: $(echo "$D" | tr -s ' \n' ' ')"
  "$SRC/scripts/config" --file "$O/.config" $D || { echo "scripts/config failed" >&2; exit 1; }
fi
"$SRC/scripts/config" --file "$O/.config" --set-str LOCALVERSION "" || { echo "setting LOCALVERSION failed" >&2; exit 1; }
"${MK[@]}" olddefconfig >>"$LOG" 2>&1 || { echo "olddefconfig failed - $LOG" >&2; exit 1; }
echo "-- .config lines that changed"
diff <(sort "$O/.config.before" 2>/dev/null) <(sort "$O/.config") | grep -E "^[<>]" \
  | grep -v "^[<>] #" | sed 's/^/    /' | head -40
echo "-- build (-j$JOBS) -> $LOG"
if ! "${MK[@]}" -j"$JOBS" bzImage modules >>"$LOG" 2>&1; then
  echo "!! build failed - putting the old bzImage and tarball back (log: $LOG)" >&2
  tail -25 "$LOG" >&2
  for f in "$O/arch/x86/boot/bzImage" "$TAR"; do
    [ -f "$f.prev" ] && mv -f "$f.prev" "$f"
  done
  exit 1
fi
echo "-- installing modules -> $MODROOT"
rm -rf "$MODROOT"
"${MK[@]}" INSTALL_MOD_PATH="$MODROOT" INSTALL_MOD_STRIP=1 modules_install >>"$LOG" 2>&1 \
  || { echo "modules_install failed - $LOG" >&2; exit 1; }
echo "-- module tarball -> $TAR"
tar czf "$TAR.new" -C "$MODROOT" lib || { echo "tar failed" >&2; exit 1; }
mv -f "$TAR.new" "$TAR"
echo "-- done (release $(cat "$O/include/config/kernel.release"))"
ls -la "$O/arch/x86/boot/bzImage" "$TAR" | sed 's/^/    /'
grep -E "^CONFIG_(KASAN|KCSAN|KMSAN|GCOV_PROFILE_ALL|FAULT_INJECTION|FAIL_FUNCTION|FAILSLAB|FUNCTION_ERROR_INJECTION|INIT_STACK)" "$O/.config" | sed 's/^/    /'
