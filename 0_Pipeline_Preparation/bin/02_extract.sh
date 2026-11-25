#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"

NAME="${1:?usage: 02_extract.sh <build-name>}"
O=$WORK/build/$NAME
DB=$WORK/db/$NAME
[ -f "$O/.config" ] || die "no $O/.config (run 01_config.sh first)"

log "prepare (untraced)"
"${KMAKE[@]}" O="$O" -j"$(nproc)" prepare modules_prepare \
  > "$WORK/build/$NAME-prepare.log" 2>&1 || { tail -20 "$WORK/build/$NAME-prepare.log"; die "prepare"; }

log "removing the target .o files"
for d in "${SURFACE_DIRS[@]}"; do find "$O/$d" -name '*.o' -delete 2>/dev/null; done
for f in "${SURFACE_FILES[@]:-}"; do rm -f "$O/$f" 2>/dev/null; done

log "CodeQL extraction: ${SURFACE_DIRS[*]}"
rm -rf "$DB"
$CODEQL database create "$DB" --language=cpp --source-root="$SRC" --overwrite \
  --command "${KMAKE[*]} O=$O -j$(nproc) ${SURFACE_DIRS[*]} ${SURFACE_FILES[*]:-}" \
  > "$WORK/build/$NAME-extract.log" 2>&1
rc=$?
log "extract rc=$rc"
[ $rc -eq 0 ] || { tail -30 "$WORK/build/$NAME-extract.log"; die "extract"; }

log "done: $DB ($(du -sh "$DB" | cut -f1))"
