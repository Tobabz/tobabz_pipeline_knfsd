#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"

LABEL="${1:?usage: 04_gcov.sh <label>}"
GB=$WORK/build/gcov
TGZ=$PREP/evidence/gcov/$LABEL.tar.gz
WORKDIR=$WORK/gcov-work/$LABEL
OUT=$PREP/evidence/gcov/$LABEL.funcs.jsonl
LLVM_COV=${LLVM_COV:-$(command -v llvm-cov-18 || command -v llvm-cov)}
[ -f "$TGZ" ] || die "missing: $TGZ"
[ -n "$LLVM_COV" ] || die "no llvm-cov (this is a clang build, so GNU gcov cannot be used)"

rm -rf "$WORKDIR"; mkdir -p "$WORKDIR"
tar xzf "$TGZ" -C "$WORKDIR"

stale=$(find "$GB" -name '*.gcda' -o -name '*.gcov' | wc -l)
if [ "$stale" -gt 0 ]; then
  find "$GB" -name '*.gcda' -delete
  find "$GB" -name '*.gcov' -delete
  log "$LABEL: removing $stale leftover measurements in the build tree"
fi

n=0
while IFS= read -r g; do
  sub="${g##*/build/gcov/}"
  case "$sub" in /*|*"/build/gcov/"*) continue ;; esac
  [ -f "$GB/${sub%.gcda}.gcno" ] || continue
  cp "$g" "$GB/$sub"; n=$((n+1))
done < <(find "$WORKDIR" -name '*.gcda')
log "$LABEL: placed $n .gcda files"
[ "$n" -gt 0 ] || die "$LABEL: not one .gcda could be placed. The paths inside the tarball do not match \
\$GB - the debugfs path is the path baked into the .gcno **at build time**, and moving the tree \
makes it differ from the path now. Tarball example: $(tar tzf "$TGZ" | grep -m1 '\.gcda$'), \$GB=$GB"

mapfile -t GCOV_DIRS < <(python3 "$(dirname "$0")/scopelib.py" gcov-dirs "$PREP" "$GB")
[ ${#GCOV_DIRS[@]} -gt 0 ] || die "the collection list is empty - \
run scopelib.py gcov-dirs '$PREP' '$GB' by hand (the build tree may be empty)"

KSRC_NAME="$(basename "$SRC")" python3 - "$PREP/evidence/gcov/_dirs.json" "$PREP" "$GB" <<'PY'
import sys, json, pathlib
out, prep, tree = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, str(pathlib.Path(prep) / "bin"))
import scopelib
rec = scopelib.gcov_survey(prep, tree)
rec["_why"] = ("the gcov **collection** list. dirs=collected, no_gcno=in scope but "
               "has no .gcno so cannot be measured, absent=the build tree has no such directory. "
               "bin/scopelib.py is the single source for reading the scope")
pathlib.Path(out).write_text(
    json.dumps(rec, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
print("  collecting from %d directories (cannot measure %d, not in the tree %d) -> %s"
      % (len(rec["dirs"]), len(rec["no_gcno"]), len(rec["absent"]), out))
PY

FAILLOG=$(mktemp)
for d in "${GCOV_DIRS[@]}"; do
  dir="$GB/${d%/}"
  [ -d "$dir" ] || continue
  ( cd "$dir" && for g in *.gcda; do
      [ -e "$g" ] || continue
      if ! out=$("$LLVM_COV" gcov -b -f "${g%.gcda}.gcno" 2>&1); then
        printf '%s/%s: %s\n' "${d%/}" "$g" \
          "$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)" >> "$FAILLOG"
      fi
    done )
done
nfail=$(wc -l < "$FAILLOG" | tr -d ' ')
if [ "${nfail:-0}" -gt 0 ]; then
  echo "  llvm-cov gcov failed ${nfail} times:" >&2
  head -10 "$FAILLOG" >&2
  if [ -z "${GCOV_ALLOW_FAIL:-}" ]; then
    rm -f "$FAILLOG"
    die "$LABEL: some .gcda files made llvm-cov fail - those are **not measured**, \
not 'ran zero times'. That is not passed over quietly (set GCOV_ALLOW_FAIL=1 once you have checked why)"
  fi
fi
rm -f "$FAILLOG"

"$WORK/venv/bin/python" - "$GB" "$OUT.tmp" "${GCOV_DIRS[@]}" <<'PY'
import os, sys, json, pathlib, re
gb, out = pathlib.Path(sys.argv[1]), sys.argv[2]
dirs = sys.argv[3:]
FUNC = re.compile(r"^function\s+(\S+)\s+called\s+(\d+)\s+returned\s+\d+%?\s+blocks executed\s+(\d+)%")
BR = re.compile(r"^branch\s+\d+\s+(taken\s+(\d+)%|never executed)")
nfn = nfile = nosrc = 0

TREE = (os.environ.get("KSRC_NAME") or "linux-7.4-rc4") + "/"


def srcrel(p):
    i = p.find(TREE)
    return p[i + len(TREE):] if i >= 0 else p

with open(out, "w") as fh:
    for d in dirs:
        for gp in (gb / d.rstrip("/")).glob("*.gcov"):
            src = None
            f_ex = f_tot = b_tak = b_tot = 0
            cur = None
            try:
                txt = gp.read_text(errors="replace").splitlines()
            except OSError:
                continue
            rel = str(gp.parent.relative_to(gb))
            srcpath = None
            for _l0 in txt[:40]:
                if ":Source:" in _l0:
                    srcpath = srcrel(_l0.split(":Source:", 1)[1].strip())
                    break
            if srcpath is None:
                nosrc += 1

            def flush(c):
                if not c:
                    return 0
                fh.write(json.dumps({
                    "fn": c["fn"], "calls": c["calls"], "blocks_pct": c["blocks"],
                    "lines_exec": c["lex"], "lines_total": c["ltot"],
                    "br_taken": c["btak"], "br_total": c["btot"],
                    "src": srcpath, "gcov": gp.name, "dir": rel,
                }, ensure_ascii=False) + "\n")
                return 1

            for ln in txt:
                m = FUNC.match(ln)
                if m:
                    nfn += flush(cur)
                    cur = dict(fn=m.group(1), calls=int(m.group(2)),
                               blocks=int(m.group(3)), lex=0, ltot=0, btak=0, btot=0)
                    continue
                mb = BR.match(ln)
                if mb:
                    hit = mb.group(2) is not None and int(mb.group(2)) > 0
                    b_tot += 1
                    b_tak += 1 if hit else 0
                    if cur:
                        cur["btot"] += 1
                        cur["btak"] += 1 if hit else 0
                    continue
                if src is None and ":Source:" in ln:
                    src = ln.split(":Source:", 1)[1].strip()
                parts = ln.split(":", 2)
                if len(parts) >= 2 and parts[1].strip().isdigit() and int(parts[1].strip()) > 0:
                    c = parts[0].strip()
                    if c and c != "-":
                        ex = c not in ("#####", "=====")
                        f_tot += 1
                        f_ex += 1 if ex else 0
                        if cur:
                            cur["ltot"] += 1
                            cur["lex"] += 1 if ex else 0
            nfn += flush(cur)
            if src:
                fh.write(json.dumps({"_file": src, "src": srcrel(src),
                                     "lines_exec": f_ex, "lines_total": f_tot,
                                     "br_taken": b_tak, "br_total": b_tot},
                                    ensure_ascii=False) + "\n")
                nfile += 1
print(f"  functions {nfn}, files {nfile}" + (f", **paths not resolved {nosrc}**" if nosrc else ""))
if nosrc:
    sys.stderr.write(f"warning: {nosrc} .gcov files have no :Source: line - those records "
                     f"cannot be keyed to a measurement and drop out of the map\n")
PY
mv "$OUT.tmp" "$OUT"
for d in "${GCOV_DIRS[@]}"; do
  find "$GB/${d%/}" -maxdepth 1 \( -name '*.gcda' -o -name '*.gcov' \) -delete 2>/dev/null
done
log "$LABEL -> $OUT ($(wc -l < "$OUT") rows)"
