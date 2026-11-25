#!/usr/bin/env bash
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
P="${PREP:-$(cd "$HERE/.." && pwd)}"
V=$P/work/vm
ROOT="$(cd "$P/.." && pwd)"
K="${1:-}"
FORCE=0; [ "${2:-}" = "--force" ] && FORCE=1
case "$K" in gcov|kasan|kcsan|kmsan) ;; *)
  echo "usage: freeze-image.sh <gcov|kasan|kcsan|kmsan> [--force]" >&2; exit 2;; esac
BASE=$V/resolute-cloudimg.img
[ -f "$BASE" ] || { echo "the base image is missing: $BASE" >&2; exit 2; }
[ -d "$V/debs" ] || { echo "the packages are missing: $V/debs (fetch them first)" >&2; exit 2; }

export LAB_JSON="${LAB_JSON:-$P/lab.json}"
export PREP="$P"
LAB_KERNEL="$K" LAB_WORKER="${LAB_WORKER:-0}" . "$P/probes/labssh.sh"
TAG="${LAB_WORKER_TAG:-$K}"
FS=$V/srv-$TAG.frozen.qcow2
FC=$V/cli-$TAG.frozen.qcow2

say() { printf '%s\n' "$*"; }
die() { say "!! $*" >&2; exit "${2:-3}"; }

RESUME=0
if pgrep -f "file=$FS," >/dev/null 2>&1; then
  RESUME=1
  say "== $K ($TAG) - the image to freeze is already up: **carrying on** (skipping create and boot)"
elif pgrep -f "file=$V/srv-$TAG" >/dev/null 2>&1 || pgrep -f "file=$V/cli-$TAG" >/dev/null 2>&1; then
  die "that lab is up (on a disk that is not the one to freeze) - run \`run-lab.sh down $K\` first" 2
fi
if [ "$RESUME" != 1 ]; then
  if [ -f "$FS" ] && [ "$FORCE" != 1 ]; then
    die "a frozen image is already there: $FS (--force makes it again)" 2
  fi
  for f in "$FS" "$FC"; do
    [ -f "$f" ] || continue
    chmod u+w "$f" 2>/dev/null || true
    mv -f "$f" "$f.bak.$(date -u +%Y%m%dT%H%M%SZ)"
  done
  say "== $K ($TAG) - making the image to freeze from the base"
  qemu-img create -q -f qcow2 -b "$BASE" -F qcow2 "$FS" 20G || die "could not create the server disk"
  qemu-img create -q -f qcow2 -b "$BASE" -F qcow2 "$FC" 20G || die "could not create the client disk"
fi

say "-- first boot (cloud-init)"
if [ "$RESUME" = 1 ]; then
  say "   (carrying on - it is already up)"
else
FREEZE=1 \
SRV_USER_DATA=server-user-data.frozen.yaml \
CLI_USER_DATA=client-user-data.frozen.yaml \
  bash "$P/vm/run-lab.sh" up "$K" 2>&1 | sed 's/^/   /'
fi
ok=no
for _ in $(seq 60); do
  srv_in true </dev/null >/dev/null 2>&1 && { ok=yes; break; }
  sleep 4
done
[ "$ok" = yes ] || die "ssh does not connect to the server (console: $V/console-srv-$TAG.log)"
ok=no
for _ in $(seq 60); do
  cli_in true </dev/null >/dev/null 2>&1 && { ok=yes; break; }
  sleep 4
done
[ "$ok" = yes ] || die "ssh does not connect to the client (console: $V/console-cli-$TAG.log)"
say "   ssh answers - waiting for cloud-init"
ci_wait() {
  local st i
  for i in $(seq 60); do
    if [ "$1" = srv ]; then
      st=$(srv_in 'sudo cloud-init status 2>/dev/null' </dev/null 2>/dev/null | tr -d '\r')
    else
      st=$(cli_in 'sudo cloud-init status 2>/dev/null' </dev/null 2>/dev/null | tr -d '\r')
    fi
    case "$st" in
      *done*|*error*|*disabled*) say "   $2 $st"; return 0;;
    esac
    sleep 20
  done
  say "   $2 cloud-init did not finish within 20 minutes (last: ${st:-no answer})"
  return 1
}
ci_wait srv server
ci_wait cli client || die "the client's cloud-init did not finish" 3

say "-- installing the nfs packages from .deb ($(ls -1 "$V"/debs/*.deb | wc -l) of them)"
tar czf /tmp/freeze-debs.$$.tgz -C "$V" debs || die "could not pack the packages"
srv_in 'cat > /tmp/debs.tgz' < /tmp/freeze-debs.$$.tgz >/dev/null 2>&1 \
  || die "could not upload the packages"
rm -f /tmp/freeze-debs.$$.tgz
OUT_INST=$(srv_in '
  set -e
  cd /tmp && rm -rf debs && tar xzf debs.tgz
  sudo LC_ALL=C DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold /tmp/debs/*.deb 2>&1 | tail -20
  echo "---dpkg-audit---"
  sudo dpkg --audit 2>&1 | head -20
' </dev/null 2>&1)
printf '%s\n' "$OUT_INST" | sed 's/^/   /'
case "$OUT_INST" in
  *"dependency problems"*)
    die "the dependencies do not line up - **nothing is fetched**. Add the .deb named above to debs/" 3;;
esac
printf '%s\n' "$OUT_INST" | awk '/---dpkg-audit---/{f=1;next} f&&NF{print "   audit: "$0}'
if printf '%s\n' "$OUT_INST" | awk '/---dpkg-audit---/{f=1;next} f&&NF{c++} END{exit !(c>0)}'; then
  die "dpkg --audit reports a broken package (the 'audit:' lines above)" 3
fi

CLI_PINS=$(sed -n 's/^  - \([a-z0-9].*=.*\)$/\1/p' "$P/vm/client-user-data.frozen.yaml" | tr '\n' ' ')
if [ -n "${CLI_PINS// /}" ]; then
  say "-- installing the client packages at their pinned versions: $CLI_PINS"
  say "   apt-get update (this mirror is slow - the limit is 3600 s)"
  LAB_CMD_TIMEOUT=3600 cli_in 'sudo apt-get update 2>&1 | tail -3' </dev/null 2>&1 \
    | sed 's/^/     /'
  CLI_OUT=$(LAB_CMD_TIMEOUT=3600 cli_in "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades $CLI_PINS 2>&1 | tail -8" </dev/null 2>&1)
  printf '%s\n' "$CLI_OUT" | sed 's/^/   /'
  case "$CLI_OUT" in
    *"Unable to locate"*|*"no installation candidate"*|*"E: "*)
      die "could not install the client packages at the pinned versions - see the reason above" 3;;
  esac
  cli_in 'dpkg-query -W' </dev/null 2>/dev/null > /tmp/cli-pkgs.$$.tsv || true
  MIS_CLI=$(CLI_PINS="$CLI_PINS" python3 - /tmp/cli-pkgs.$$.tsv <<'PY'
import os, pathlib, sys
have = {}
for line in pathlib.Path(sys.argv[1]).read_text(errors="replace").splitlines():
    f = line.split()
    if len(f) >= 2:
        have[f[0].split(":")[0]] = f[1]
bad = []
for pv in (os.environ.get("CLI_PINS") or "").split():
    if "=" not in pv:
        continue
    p, v = pv.split("=", 1)
    if have.get(p) != v:
        bad.append(f"{p}: wanted {v} · have {have.get(p) or 'nothing'}")
print("\n".join(bad))
PY
)
  rm -f /tmp/cli-pkgs.$$.tsv
  if [ -n "$MIS_CLI" ]; then
    printf '%s\n' "$MIS_CLI" | sed 's/^/   !! /'
    die "the client package versions differ from the pinned ones" 4
  fi
  say "   every client package version matches"
fi

say "-- bringing the services up"
srv_in 'sudo exportfs -ra && sudo systemctl enable --now nfs-server >/dev/null 2>&1; \
        sleep 3; systemctl is-active nfs-server nfsdcld rpcbind | paste -sd" "' \
  </dev/null 2>&1 | sed 's/^/   /'
srv_in 'sudo lab-status > /var/log/lab-status.txt 2>&1 || true' </dev/null >/dev/null 2>&1

if [ -f "$V/debs/closure.tsv" ]; then
  say "-- comparing the dependency closure versions ($(wc -l < "$V/debs/closure.tsv") of them)"
  srv_in 'cat > /tmp/closure.tsv' < "$V/debs/closure.tsv" >/dev/null 2>&1
  MIS=$(srv_in '
    while IFS=$(printf "\t") read -r p want; do
      [ -n "$p" ] || continue
      have=$(dpkg-query -W -f=\${Version} "$p" 2>/dev/null || true)
      [ -z "$have" ] && continue
      [ "$have" = "$want" ] || echo "$p: recorded $want · now $have"
    done < /tmp/closure.tsv' </dev/null 2>&1)
  PINNED_NAMES=$(ls -1 "$V"/debs/*.deb 2>/dev/null \
    | sed 's#.*/##; s/_.*//' | sed 's/%3a/:/' | sort -u | tr '\n' ' ')
  MIS_PIN=""; MIS_BASE=""
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    nm="${line%%:*}"
    case " $PINNED_NAMES " in
      *" $nm "*) MIS_PIN="$MIS_PIN$line"$'\n';;
      *)         MIS_BASE="$MIS_BASE$line"$'\n';;
    esac
  done <<< "$MIS"
  if [ -n "$MIS_PIN" ]; then
    printf '%s' "$MIS_PIN" | sed 's/^/   !! /'
    die "a **pinned package** is at a different version from the .deb - the install did not take" 4
  fi
  if [ -n "$MIS_BASE" ]; then
    say "   the base packages differ from the old disk (reporting it and writing it into the stamp):"
    printf '%s' "$MIS_BASE" | sed 's/^/     · /'
    printf '%s' "$MIS_BASE" > "$V/frozen-$TAG.base-diff.txt"
  else
    say "   all the same"
  fi
fi

say "-- fixture.sh - the exported directory as declared"
bash "$P/vm/fixture.sh" "$K" 2>&1 | sed 's/^/   /' || die "fixture.sh failed" 4

say "-- check (a) in-scope sanitizer reports in the boot dmesg"
echo '{"cand_id":"freeze","oracle":[]}' > /tmp/freeze.h.$$.json
NBOOT=$(srv_in 'sudo dmesg' </dev/null 2>/dev/null \
  | PREP="$P" S2="$ROOT/2_LLM_Harness_Seed_Generator" \
    python3 "$ROOT/4_Targeted_Fuzzing/bin/oracle.py" - \
      --cand freeze --harness /tmp/freeze.h.$$.json --kernel "$K" --json 2>/dev/null \
  | PREP="$P" ORC="$ROOT/4_Targeted_Fuzzing/bin/oracle.py" python3 -c '
import importlib.util, json, os, re, sys
spec = importlib.util.spec_from_file_location("orc", os.environ["ORC"])
orc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(orc)
scope = orc.in_scope_fns()
d = json.load(sys.stdin) or {}
n, norig, heads = 0, 0, []
for r in (d.get("reports") or []):
    m = re.search(r" in ([A-Za-z_][A-Za-z0-9_.]*)", str(r.get("head") or ""))
    fn = m.group(1) if m else next(
        (f for f in (r.get("frames") or [])
         if f not in ("dump_stack_lvl", "print_report", "kasan_report",
                      "srso_alias_return_thunk")), "")
    if orc.base_fn(fn) in scope:
        n += 1
        heads.append(fn)
    elif orc.origin_knfsd(r.get("text"), scope):
        norig += 1
        heads.append(fn + " (origin " + orc.origin_knfsd(r.get("text"), scope)[0] + ")")
print(n, norig)
print("   reports whose head function is in scope:", sorted(set(heads))[:6], file=sys.stderr)
')
NORIG=$(printf '%s' "$NBOOT" | awk '{print $2}')
NBOOT=$(printf '%s' "$NBOOT" | awk '{print $1}')
rm -f /tmp/freeze.h.$$.json
say "   in-scope reports: ${NBOOT:-?} (head function) · ${NORIG:-?} (head out of scope, origin stack is KNFSD)"
[ "${NBOOT:-1}" = 0 ] || die "the boot dmesg has in-scope sanitizer reports (${NBOOT})" 4
[ "${NORIG:-1}" = 0 ] || die "the boot dmesg has reports whose head is out of scope but whose origin stack is KNFSD (${NORIG})" 4

say "-- check (b) client records in /var/lib/nfs"
NREC=$(srv_in 'sudo python3 - <<PY
import os, sqlite3
n = 0
p = "/var/lib/nfs/nfsdcld/main.sqlite"
if os.path.exists(p):
    c = sqlite3.connect(p)
    for (t,) in c.execute("select name from sqlite_master where type=\"table\""):
        if t in ("parameters", "grace"):
            continue
        n += c.execute("select count(*) from \"%s\"" % t).fetchone()[0]
n += len(os.listdir("/var/lib/nfs/v4recovery")) if os.path.isdir("/var/lib/nfs/v4recovery") else 0
print(n)
PY' </dev/null 2>/dev/null | tr -dc '0-9')
say "   client records: ${NREC:-?}"
[ "${NREC:-1}" = 0 ] || die "client records are still in nfsdcld or v4recovery (${NREC})" 4

say "-- check (c) only what is declared in the exported directory"
DECL=$(python3 - "$LAB_JSON" <<'PY'
import json, sys
e = (json.load(open(sys.argv[1])) or {}).get("export") or {}
print(" ".join(sorted(set(filter(None, [e.get("file")] + list((e.get("files") or {}).values()))))))
PY
)
EPATH=$(python3 -c "import json,sys;print((json.load(open(sys.argv[1])).get('export') or {}).get('path') or '/srv/nfs')" "$LAB_JSON")
HAVE=$(srv_in "ls -1A $EPATH 2>/dev/null | sort | tr '\n' ' '" </dev/null 2>/dev/null | tr -s ' ' | sed 's/ *$//')
WANT=$(printf '%s' "$DECL" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ *$//')
say "   declared: $WANT"
say "   actual: $HAVE"
[ "$HAVE" = "$WANT" ] || die "the exported directory has an item that is not declared (or is missing one)" 4

say "-- check (+) nlockmgr in rpcinfo"
srv_in 'sudo rpcinfo -p 127.0.0.1 | grep -c nlockmgr' </dev/null 2>/dev/null \
  | sed 's/^/   nlockmgr registration line: /'

srv_in 'dpkg-query -W | grep -E "^(nfs-|rpcbind|keyutils|libnfsidmap|libtirpc|libevent-core|libwrap|libsqlite3|libnl-)"' \
  </dev/null > "$V/frozen-$TAG.pkgs.tsv" 2>/dev/null || true
say "   wrote the $(wc -l < "$V/frozen-$TAG.pkgs.tsv") nfs packages beside the stamp"

say "-- clearing the logs and shutting down cleanly"
srv_in 'sudo journalctl --rotate >/dev/null 2>&1; sudo journalctl --vacuum-time=1s >/dev/null 2>&1; \
        sudo rm -f /var/log/syslog* /var/log/kern.log* 2>/dev/null; sync' </dev/null >/dev/null 2>&1
cli_in 'sudo journalctl --rotate >/dev/null 2>&1; sudo journalctl --vacuum-time=1s >/dev/null 2>&1; sync' \
  </dev/null >/dev/null 2>&1
srv_in 'sudo poweroff' </dev/null >/dev/null 2>&1 || true
cli_in 'sudo poweroff' </dev/null >/dev/null 2>&1 || true
for _ in $(seq 60); do
  pgrep -f "file=$FS," >/dev/null 2>&1 || pgrep -f "file=$FC," >/dev/null 2>&1 || break
  sleep 2
done
pgrep -f "file=$FS," >/dev/null 2>&1 && { pkill -f "file=$FS," ; say "   killed the server QEMU"; }
pgrep -f "file=$FC," >/dev/null 2>&1 && { pkill -f "file=$FC," ; say "   killed the client QEMU"; }
sleep 2

chmod a-w "$FS" "$FC"
say "-- taking the hashes (size: $(du -sh "$FS" | cut -f1) · $(du -sh "$FC" | cut -f1))"
SH_S=$(sha256sum "$FS" | cut -d' ' -f1)
SH_C=$(sha256sum "$FC" | cut -d' ' -f1)
python3 - "$V/frozen-$TAG.json" "$K" "$TAG" "$FS" "$SH_S" "$FC" "$SH_C" \
         "$P/vm/server-user-data.frozen.yaml" "$P/vm/client-user-data.frozen.yaml" \
         "$P/vm/fixture.sh" "$V/debs" <<'PY'
import datetime, hashlib, json, pathlib, sys
out, kern, tag, fs, shs, fc, shc, sud, cud, fix, debs = sys.argv[1:12]


def h(p):
    return "sha256:" + hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()[:16]


d = {
    "kernel": kern, "tag": tag,
    "at": datetime.datetime.now().astimezone().isoformat(),
    "server_image": fs, "server_sha256": shs,
    "client_image": fc, "client_sha256": shc,
    "server_user_data": h(sud), "client_user_data": h(cud), "fixture_sh": h(fix),
    "debs": {p.name: h(p) for p in sorted(pathlib.Path(debs).glob("*.deb"))},
    "nfs_packages": dict(
        l.split(None, 1) for l in
        pathlib.Path(out).with_suffix("").with_name(
            pathlib.Path(out).stem + ".pkgs.tsv").read_text().split("\n")
        if l.strip()) if pathlib.Path(out).with_name(
            pathlib.Path(out).stem + ".pkgs.tsv").is_file() else {},
    "base_diff_vs_old_lab": (
        pathlib.Path(out).with_name(pathlib.Path(out).stem + ".base-diff.txt")
        .read_text().split("\n")
        if pathlib.Path(out).with_name(
            pathlib.Path(out).stem + ".base-diff.txt").is_file() else []),
    "_why": "**a new overlay over this image is made for every pair**, so the baseline "
            "and the trial start from the same state. The content of this file becomes the "
            "`fixture_reset` stamp, which lets 'from which starting state was this judged' be "
            "told apart later. The server packages went in only as .deb files from `debs/` - apt is not involved.",
}
pathlib.Path(out).write_text(json.dumps(d, ensure_ascii=False, indent=1) + "\n")
print(f"   → {out}")
PY
say "== frozen: $FS"
say "   from now on 'run-lab.sh up \$K' brings it up on a **new overlay** over this image"
