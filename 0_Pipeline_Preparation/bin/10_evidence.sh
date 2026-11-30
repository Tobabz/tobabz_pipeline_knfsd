#!/bin/bash
set -uo pipefail
source "$(dirname "$0")/common.sh"

QLOUT=$WORK/ql/out
EVQL=$PREP/evidence/ql
TGZ=$EVQL/extract.tar.gz
MAN=$EVQL/MANIFEST.json
CSVS=(q_alias q_argstores q_diag q_direct q_fns q_indirect q_paramflow q_postgate q_stores)
ACT="${1:-check}"

manifest() {
  python3 - "$QLOUT" "$PREP" "${CSVS[@]}" <<'PY'
import hashlib, json, os, subprocess, sys, time
qlout, prep, names = sys.argv[1], sys.argv[2], sys.argv[3:]
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()
files = {}
for n in names:
    p = os.path.join(qlout, n + ".csv")
    if not os.path.isfile(p):
        sys.exit(f"missing: {p} - cannot make the snapshot")
    with open(p, encoding="utf-8", errors="replace") as fh:
        rows = sum(1 for _ in fh) - 1
    files[n] = {"sha256": sha(p), "rows": rows, "bytes": os.path.getsize(p)}
lock = os.path.join(prep, "ql", "codeql-pack.lock.yml")
ver = "?"
try:
    ver = subprocess.run([os.path.join(prep, "work/codeql/codeql/codeql"), "version",
                          "--format=terse"], capture_output=True, text=True,
                         timeout=60).stdout.strip() or "?"
except Exception:
    pass
print(json.dumps({
    "_why": "the record of the E2 extraction CSVs. These CSVs **cannot be produced again** - the "
            "codeql/cpp-all pack that ql/qlpack.yml depends on is not in this tree (measured). So the CSVs "
            "themselves are the record, and evidence/ql/extract.tar.gz carries them in the repository.",
    "codeql_version": ver,
    "qlpack_lock_sha256": sha(lock) if os.path.isfile(lock) else None,
    "snapshot_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "files": files,
}, ensure_ascii=False, indent=1, sort_keys=True))
PY
}

case "$ACT" in
snapshot)
  mkdir -p "$EVQL"
  for n in "${CSVS[@]}"; do
    [ -f "$QLOUT/$n.csv" ] || die "$QLOUT/$n.csv is missing - ql/run_extract.sh has to produce it"
  done
  manifest > "$MAN.tmp" || die "cannot write the MANIFEST"
  mv "$MAN.tmp" "$MAN"
  tar czf "$TGZ.tmp" -C "$QLOUT" $(printf '%s.csv ' "${CSVS[@]}") || die "tar failed"
  mv "$TGZ.tmp" "$TGZ"
  log "snapshot -> $TGZ ($(du -h "$TGZ" | cut -f1)) · $MAN"
  bash "$0" derive || die "cannot derive the extraction evidence"
  ;;
restore)
  [ -f "$TGZ" ] || die "$TGZ is missing"
  mkdir -p "$QLOUT"
  tar xzf "$TGZ" -C "$QLOUT" || die "tar extraction failed"
  log "restored -> $QLOUT"
  bash "$0" check
  ;;
check)
  [ -f "$MAN" ] || die "$MAN is missing - run bin/10_evidence.sh snapshot first"
  python3 - "$MAN" "$QLOUT" <<'PY'
import hashlib, json, os, sys
man, qlout = json.load(open(sys.argv[1])), sys.argv[2]
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()
bad = []
for n, rec in sorted(man["files"].items()):
    p = os.path.join(qlout, n + ".csv")
    if not os.path.isfile(p):
        bad.append(f"{n}: missing (10_evidence.sh restore)")
    elif sha(p) != rec["sha256"]:
        bad.append(f"{n}: the hash differs from the MANIFEST")
print(" %d CSVs · codeql %s · snapshot %s"
      % (len(man["files"]), man.get("codeql_version"), man.get("snapshot_utc")))
if bad:
    for b in bad:
        print("  **" + b + "**")
    sys.exit(1)
print(" all match")
PY
  ;;
derive)
  [ -f "$QLOUT/q_postgate.csv" ] || die "q_postgate.csv is missing (10_evidence.sh restore)"
  python3 - "$QLOUT/q_postgate.csv" "$PREP/evidence/postgate_sites.jsonl" <<'PY'
import csv, json, os, sys
src, out = sys.argv[1], sys.argv[2]
rows = []
with open(src, newline="", encoding="utf-8") as fh:
    for r in csv.DictReader(fh):
        rows.append({"caller": r["caller_fn"], "callee": r["callee_fn"],
                     "site_line": int(r["site_line"]), "gate": r["gate_fn"]})
rows.sort(key=lambda r: (r["caller"], r["callee"], r["site_line"], r["gate"]))
tmp = out + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    for r in rows:
        fh.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
os.replace(tmp, out)
sites = {(r["caller"], r["callee"], r["site_line"]) for r in rows}
print("  postgate_sites.jsonl %d rows · **%d distinct call sites**"
      % (len(rows), len(sites)))
print("    the difference of %d is a site **dominated by two gates** "
      "(for example the dput in nfsd_lookup, under both nfsd_lookup_dentry and fh_verify)."
      % (len(rows) - len(sites)))
PY
  if [ -f "$QLOUT/u2_local_only.csv" ]; then
    python3 - "$QLOUT/u2_local_only.csv" "$PREP/evidence/u2_candidates.csv" <<'PY'
import csv, os, sys
src, out = sys.argv[1], sys.argv[2]
rows = []
with open(src, newline="", encoding="utf-8") as fh:
    for r in csv.DictReader(fh):
        t, f = int(r["call_sites"]), int(r["fail_sites"])
        rows.append((r["fn"], r["file"], t, f, "exclusive" if t == f else "shared"))
rows.sort()
tmp = out + ".tmp"
with open(tmp, "w", newline="", encoding="utf-8") as fh:
    w = csv.writer(fh)
    w.writerow(["fn", "file", "call_sites", "fail_sites", "verdict"])
    w.writerows(rows)
os.replace(tmp, out)
print("  u2_candidates.csv %d rows · exclusive %d"
      % (len(rows), sum(1 for r in rows if r[4] == "exclusive")))
PY
  else
    echo "  u2_local_only.csv is missing - u2_candidates.csv is left as it is."
    echo "  **the \`verdict\` column of that file is not a query result; it was added by hand**"
    echo "  (the query yields only four columns: fn, file, call_sites, fail_sites). The rule is"
    echo "  fail_sites == call_sites -> exclusive, anything else shared. The two rows there now"
    echo "  (ERR_PTR 454/1 · xprt_destroy 3/1) are both shared, which matches the rule."
  fi
  ;;
*)
  echo "usage: 10_evidence.sh {snapshot|restore|derive|check}" >&2
  exit 2
  ;;
esac
