#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"

NAME="${1:?usage: 03_validate.sh <build-name>}"
O=$WORK/build/$NAME
DB=$WORK/db/$NAME
OUT=$PREP/evidence/validate-$NAME
mkdir -p "$OUT"
[ -d "$DB" ] || die "no DB: $DB"
fail=0

q() {
  local d rc; d=$(mktemp -d) || die "cannot make a temporary directory"
  printf '%s\n' "$1" > "$d/q.ql"
  if ! cp "$PREP/ql/qlpack.yml" "$d/"; then
    echo "  !! cannot copy the validation query pack" >&2
    : > "$2"; rm -rf "$d"; fail=1; return 1
  fi
  cp "$PREP/ql/codeql-pack.lock.yml" "$d/" 2>/dev/null || true
  if $CODEQL query run --database="$DB" "$d/q.ql" --output="$d/q.bqrs" >/dev/null 2>&1 \
      && $CODEQL bqrs decode --format=csv --no-titles "$d/q.bqrs" | tr -d '"' > "$2"; then
    rc=0
  else
    rc=$?
    echo "  !! CodeQL validation query failed: $(basename "$2")" >&2
    : > "$2"
    fail=1
  fi
  rm -rf "$d"
  return $rc
}

q 'import cpp
from Function f where f.hasDefinition() select f.getName()' "$OUT/db-fn-pre.txt"
sort -u "$OUT/db-fn-pre.txt" -o "$OUT/db-fn-pre.txt"
log "[1/5] file count in the DB vs the built .o files"
q 'import cpp
from File f where exists(Function g | g.getFile()=f and g.hasDefinition()) and f.getRelativePath().matches("%.c")
select f.getRelativePath()' "$OUT/db-files.txt"
sort -u "$OUT/db-files.txt" -o "$OUT/db-files.txt"
: > "$OUT/obj-files.txt"
for d in "${SURFACE_DIRS[@]}"; do
  find "$O/${d%/}" -maxdepth 1 -name '*.o' ! -name 'built-in.o' 2>/dev/null \
    | sed "s|^$O/||; s|\.o$|.c|" >> "$OUT/obj-files.txt"
done
sort -u "$OUT/obj-files.txt" -o "$OUT/obj-files.txt"
: > "$OUT/composite.txt"; : > "$OUT/obj-real.txt"
while read -r c; do
  [ -f "$SRC/$c" ] && echo "$c" >> "$OUT/obj-real.txt" || echo "$c" >> "$OUT/composite.txt"
done < "$OUT/obj-files.txt"
comm -23 "$OUT/obj-real.txt" "$OUT/db-files.txt" > "$OUT/no-func.txt"
echo "  .o=$(wc -l < "$OUT/obj-files.txt") (composite $(wc -l < "$OUT/composite.txt")) with source=$(wc -l < "$OUT/obj-real.txt") DB=$(wc -l < "$OUT/db-files.txt") no function=$(wc -l < "$OUT/no-func.txt")"
: > "$OUT/no-func-unexplained.txt"
while read -r c; do
  objf="$O/${c%.c}.o"; [ -f "$objf" ] || { echo "$c (no .o)" >> "$OUT/no-func-unexplained.txt"; continue; }
  syms=$(nm --defined-only "$objf" 2>/dev/null | awk '$2=="T"||$2=="t"{print $3}' | grep -v '^\.L' | grep -vE '^(__SCT__|__pfx_)|^(init|cleanup)_module$')
  if [ -z "$syms" ]; then echo "  explained (data only): $c"; continue; fi
  missing=$(comm -23 <(echo "$syms" | sort -u) "$OUT/db-fn-pre.txt" 2>/dev/null | head -3)
  if [ -z "$missing" ]; then echo "  explained (macro generated): $c"; else echo "$c <- $missing" >> "$OUT/no-func-unexplained.txt"; fi
done < "$OUT/no-func.txt"
[ -s "$OUT/no-func-unexplained.txt" ] && { echo "  !! files with no function and no explanation:"; cat "$OUT/no-func-unexplained.txt"; fail=1; }

log "[2/5] symbols nm defines are a subset of the DB functions"
q 'import cpp
from Function f where f.hasDefinition() select f.getName()' "$OUT/db-fn.txt"
sort -u "$OUT/db-fn.txt" -o "$OUT/db-fn.txt"
: > "$OUT/nm.txt"
for d in "${SURFACE_DIRS[@]}"; do
  nm --defined-only "$O/${d%/}"/*.o 2>/dev/null | awk '$2=="T"||$2=="t"{print $3}' >> "$OUT/nm.txt"
done
grep -v '^\.L' "$OUT/nm.txt" | sort -u > "$OUT/nm-u.txt"; mv "$OUT/nm-u.txt" "$OUT/nm.txt"
comm -23 "$OUT/nm.txt" "$OUT/db-fn.txt" > "$OUT/nm-missing.txt"
grep -vE '^(__SCT__|__pfx_)|^(init|cleanup)_module$' "$OUT/nm-missing.txt" > "$OUT/nm-missing-real.txt" || true
echo "  nm=$(wc -l < "$OUT/nm.txt") missing=$(wc -l < "$OUT/nm-missing.txt") (after the explained exceptions $(wc -l < "$OUT/nm-missing-real.txt"))"
[ -s "$OUT/nm-missing-real.txt" ] && { echo "  !! symbols missing with no explanation:"; head -20 "$OUT/nm-missing-real.txt"; fail=1; }

log "[3/5] EDG parse errors"
grep -cE 'line [0-9]+: error:' "$DB"/log/build-tracer.log > "$OUT/edg-errors.txt" 2>/dev/null || echo 0 > "$OUT/edg-errors.txt"
n=$(cat "$OUT/edg-errors.txt"); echo "  EDG error lines: $n"
if [ "$n" -gt 0 ]; then
  grep -oE 'line [0-9]+: error: .{0,80}' "$DB"/log/build-tracer.log | sort | uniq -c | sort -rn | head -10 > "$OUT/edg-top.txt"
  cat "$OUT/edg-top.txt"; fail=1
fi

log "[4/5] the DB's source == the tree on disk (sample of 40)"
SZ=$WORK/db/$NAME/src.zip
if [ -f "$SZ" ]; then
  SZD=$(mktemp -d) || die "cannot make a temporary directory"
  trap 'rm -rf "$SZD"' EXIT
  (cd "$SZD" && unzip -qo "$SZ" >/dev/null 2>&1)
  bad=0; n=0
  while read -r rel; do
    a=$SZD/$rel; [ -f "$a" ] || a=$(find "$SZD" -path "*/$rel" -print -quit 2>/dev/null); b=$SRC/$rel
    [ -f "$a" ] && [ -f "$b" ] || continue
    n=$((n+1)); cmp -s "$a" "$b" || { bad=$((bad+1)); echo "  mismatch: $rel"; }
  done < <(head -40 "$OUT/db-files.txt")
  echo "  compared $n, mismatched $bad"; [ "$bad" -gt 0 ] && fail=1
else echo "  no src.zip - skipped"; fi

log "[5/5] source tarball hash"
archive="$(basename "$SRC").tar.xz"
if [ -f "$WORK/src/$archive" ] && [ -f "$WORK/src/sha256sums.asc" ]; then
  if hash_out=$(cd "$WORK/src" && grep -F "$archive" sha256sums.asc | sha256sum -c 2>&1); then
    echo "  $(printf '%s\n' "$hash_out" | tail -1)"
  else
    echo "  !! source tarball hash verification failed: $archive" >&2
    printf '%s\n' "$hash_out" | tail -3 >&2
    fail=1
  fi
else
  echo "  source archive/checksum absent - skipped"
fi

echo
[ $fail -eq 0 ] && echo "=== verification passed ===" || echo "=== verification failed (see the !! lines) ==="
exit $fail
