#!/bin/bash
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
S4="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$S4/.." && pwd)"
PREP="${PREP:-$ROOT/0_Pipeline_Preparation}"
MODE="${1:-kasan}"
SRC="${KERNEL_SRC:-$PREP/work/src/linux-7.4-rc4}"
O="$PREP/work/build/$MODE"
DIR="$PREP/work/kmod/$MODE"
[ -f "$SRC/samples/kmemleak/kmemleak-test.c" ] || {
  echo "!! the tree has no samples/kmemleak/kmemleak-test.c" >&2; exit 2; }
[ -f "$O/.config" ] || { echo "!! there is no build tree: $O" >&2; exit 2; }

mkdir -p "$DIR"
cp -f "$SRC/samples/kmemleak/kmemleak-test.c" "$DIR/"
cat > "$DIR/Makefile" <<'MK'
obj-m += kmemleak-test.o
MK
echo "-- building the module (the build tree $O · the kernel is not touched)"
make -C "$SRC" O="$O" M="$DIR" CC=clang HOSTCC=clang LLVM_IAS=1 modules \
  > "$DIR/build.log" 2>&1
rc=$?
if [ "$rc" != 0 ] || [ ! -f "$DIR/kmemleak-test.ko" ]; then
  echo "!! the module build failed (rc=$rc) - the tail of the log:" >&2
  tail -12 "$DIR/build.log" >&2
  exit 1
fi
SHA="sha256:$(sha256sum "$DIR/kmemleak-test.ko" | cut -c1-16)"
echo "  → $DIR/kmemleak-test.ko  $SHA"
echo "  vmlinux sha256:$(sha256sum "$O/vmlinux" | cut -c1-16)  (it must not change)"
echo "  vermagic: $(strings "$DIR/kmemleak-test.ko" | grep -m1 vermagic)"
printf '%s\n' "$SHA" > "$DIR/kmemleak-test.ko.sha256"
