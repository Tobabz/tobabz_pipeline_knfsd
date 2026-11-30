#!/usr/bin/env bash
set -uo pipefail

S2="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREP="$(cd "$S2/../0_Pipeline_Preparation" && pwd)"
SRC="${KERNEL_SRC:-$PREP/work/src/linux-7.4-rc4}"
BASE_CFG="${BASE_CFG:-$PREP/config/gcov.config}"
JOBS="${JOBS:-6}"

MODE="${1:?usage: build_kernel.sh kasan|kcsan|kmsan  (CONFIG_ONLY=1 stops after the config)}"
case "$MODE" in kasan|kcsan|kmsan) ;; *)
  echo "mode is kasan|kcsan|kmsan" >&2; exit 2 ;; esac
eval "$(MODE="$MODE" python3 - "$PREP/lab.json" <<'PYL'
import json, os, sys
k = (json.load(open(sys.argv[1]))["kernels"].get(os.environ["MODE"]) or {})
print("WANT_KMEMLEAK=%d" % (1 if k.get("kmemleak") else 0))
print("WANT_FAULT=%d" % (1 if k.get("fault_injection") else 0))
PYL
)" || { echo "could not read the oracle declaration of $MODE from lab.json" >&2; exit 2; }

O="$PREP/work/build/$MODE"
REC="$S2/out/config-$MODE"
LOG="$S2/out/build-$MODE.log"
mkdir -p "$O" "$REC" "$S2/out"

say() { printf '\n\033[1m── %s\033[0m\n' "$*"; }
die() { echo "!! $*" >&2; exit 1; }

[ -f "$SRC/Makefile" ]  || die "no kernel source: $SRC"
[ -f "$BASE_CFG" ]      || die "no input config: $BASE_CFG"
command -v clang >/dev/null || die "no clang (S0 built with clang - they must not be mixed)"

KMAKE=(make -C "$SRC" CC=clang HOSTCC=clang LLVM_IAS=1)
cfg() { "$SRC/scripts/config" --file "$O/.config" "$@" >/dev/null 2>&1; }

say "0. the input config"
cp "$BASE_CFG" "$O/.config"
cp "$BASE_CFG" "$REC/input.config"
sha256sum "$BASE_CFG" | tee "$REC/input.config.sha256"

say "1. clearing the options that get in the way of the build (the same list as S0's 01_config.sh)"
cfg -d LTO_CLANG -d LTO_CLANG_THIN -d LTO_CLANG_FULL -d CFI_CLANG \
    -d DEBUG_INFO_BTF -d DEBUG_INFO_BTF_MODULES \
    -d MODULE_SIG -d MODULE_SIG_ALL -d SECURITY_LOCKDOWN_LSM \
    -d MODVERSIONS -d GENDWARFKSYMS -d EXTENDED_MODVERSIONS -d BASIC_MODVERSIONS \
    -d SYSTEM_TRUSTED_KEYS -d SYSTEM_REVOCATION_KEYS \
    --set-str SYSTEM_TRUSTED_KEYS "" --set-str SYSTEM_REVOCATION_KEYS ""
cfg -d GCOV_KERNEL -d GCOV_PROFILE_ALL
cfg -d KASAN -d KCSAN -d KMSAN -d UBSAN -d DEBUG_KMEMLEAK

say "2. turning $MODE on"
cfg -e DEBUG_KERNEL -e DEBUG_FS -e STACKTRACE -e KCOV -e KCOV_INSTRUMENT_ALL
case "$MODE" in
  kasan)
    cfg -e KASAN -e KASAN_GENERIC -e KASAN_INLINE -e KASAN_VMALLOC \
        -e KASAN_STACK
    cfg -e UBSAN -e UBSAN_BOUNDS -e UBSAN_SHIFT
    cfg -e KPROBES -e KPROBE_EVENTS -e DEBUG_FS -e SUNRPC_DEBUG
    cfg -e KASAN_MULTI_SHOT 2>/dev/null || \
      echo "  warning: there is no KASAN_MULTI_SHOT symbol - kasan_multi_shot has to be given on the kernel command line" >&2
    MUST="KASAN KASAN_GENERIC UBSAN KCOV"
    ;;
  kcsan)
    cfg -e KCSAN -e KCSAN_EARLY_ENABLE -e KCSAN_INTERRUPT_WATCHER
    cfg -e KCSAN_SELFTEST -e KCSAN_DELAY_RANDOMIZE -e KCSAN_SKIP_WATCH_RANDOMIZE
    cfg -e KCSAN_REPORT_RACE_UNKNOWN_ORIGIN
    cfg -e KCSAN_ASSUME_PLAIN_WRITES_ATOMIC -e KCSAN_REPORT_VALUE_CHANGE_ONLY
    cfg --set-val KCSAN_REPORT_ONCE_IN_MS 1000
    cfg --set-val KCSAN_NUM_WATCHPOINTS 64
    cfg --set-val KCSAN_UDELAY_TASK 80
    cfg --set-val KCSAN_UDELAY_INTERRUPT 20
    cfg --set-val KCSAN_SKIP_WATCH 4000
    MUST="KCSAN KCSAN_EARLY_ENABLE SMP KCOV"
    ;;
  kmsan)
    cfg -e KMSAN -e KMSAN_CHECK_PARAM_RETVAL
    cfg -d KEXEC_HANDOVER -d KEXEC_HANDOVER_ENABLE_DEFAULT -d KFENCE
    MUST_OFF="KEXEC_HANDOVER KFENCE"
    cfg -e UBSAN -e UBSAN_BOUNDS -e UBSAN_ARRAY_BOUNDS -e UBSAN_SHIFT \
        -e UBSAN_BOOL -e UBSAN_ENUM
    MUST="KMSAN KCOV"
    ;;
esac
if [ "${WANT_KMEMLEAK:-0}" = 1 ]; then
  cfg -e DEBUG_KMEMLEAK -e DEBUG_KMEMLEAK_AUTO_SCAN
  cfg --set-val DEBUG_KMEMLEAK_MEM_POOL_SIZE 16000
  MUST="$MUST DEBUG_KMEMLEAK"
fi
if [ "${WANT_FAULT:-0}" = 1 ]; then
  cfg -e FAULT_INJECTION -e FAULT_INJECTION_DEBUG_FS -e FAILSLAB -e FAIL_FUNCTION
  cfg -e FUNCTION_ERROR_INJECTION -e BPF_KPROBE_OVERRIDE
  MUST="$MUST FAULT_INJECTION FAILSLAB FAIL_FUNCTION FUNCTION_ERROR_INJECTION"
fi
cfg --set-str LOCALVERSION "-$MODE"

if [ "${CONFIG_ONLY:-0}" = 1 ]; then
  say "3. olddefconfig (CONFIG_ONLY - stopping here)"
else
  say "3. olddefconfig"
fi
"${KMAKE[@]}" O="$O" olddefconfig > "$REC/olddefconfig.log" 2>&1 \
  || { tail -20 "$REC/olddefconfig.log"; die "olddefconfig failed"; }
cp "$O/.config" "$REC/result.config"

say "4. checking the config"
for sym in ${MUST_OFF:-}; do
  if grep -q "^CONFIG_$sym=y" "$O/.config"; then
    die "CONFIG_$sym is on - this kernel panics while booting"
  fi
done
for sym in $MUST; do
  grep -q "^CONFIG_$sym=y" "$O/.config" \
    || die "CONFIG_$sym is not =y (olddefconfig put it back) - building it like this leaves no instrumentation"
  echo "  CONFIG_$sym=y"
done
grep -q '^CONFIG_LOCALVERSION="-'"$MODE"'"' "$O/.config" || die "the LOCALVERSION did not take"
REL="$("${KMAKE[@]}" O="$O" -s kernelrelease 2>/dev/null | tail -1)"
echo "  kernelrelease = $REL"

if [ "${CONFIG_ONLY:-0}" = 1 ]; then
  say "CONFIG_ONLY - stopping here"
  exit 0
fi

if [ "${CONFIG_ONLY:-0}" = 1 ]; then
  echo "-- made only the .config: $O/.config"
  exit 0
fi
say "5. bzImage + modules (-j$JOBS)"
date +'  start %H:%M:%S'
"${KMAKE[@]}" O="$O" -j"$JOBS" bzImage modules >> "$LOG" 2>&1 \
  || { tail -30 "$LOG"; die "the build failed - log: $LOG"; }
date +'  end   %H:%M:%S'
[ -f "$O/arch/x86/boot/bzImage" ] || die "there is no bzImage"
ls -la "$O/arch/x86/boot/bzImage"

say "6. packing the modules"
MODROOT="$PREP/work/modroot-$MODE"
rm -rf "$MODROOT"; mkdir -p "$MODROOT"
"${KMAKE[@]}" O="$O" INSTALL_MOD_PATH="$MODROOT" INSTALL_MOD_STRIP=1 \
  modules_install >> "$LOG" 2>&1 || die "modules_install failed"
TGZ="$PREP/work/vm/modules-$MODE.tar.gz"
tar czf "$TGZ" -C "$MODROOT" lib || die "tar failed"
ls -la "$TGZ"

say "done - $MODE"
echo "  kernel   $O/arch/x86/boot/bzImage"
echo "  release  $REL"
echo "  modules  $TGZ"
echo "  config $REC/result.config"
