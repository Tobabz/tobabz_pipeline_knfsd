FX_KEEP=$(python3 - "$LAB_JSON" <<'PY'
import json, sys
e = (json.load(open(sys.argv[1])) or {}).get("export") or {}
ns = set(filter(None, [e.get("file")] + list((e.get("files") or {}).values())))
print(" ".join(f"! -name {n}" for n in sorted(ns)))
PY
)
FX_PATH=$(python3 -c "import json,sys;print((json.load(open(sys.argv[1])).get('export') or {}).get('path') or '')" "$LAB_JSON")
fx_reset() {
FX_XDECL=$(python3 -c "import json,sys;print(json.dumps((json.load(open(sys.argv[1])).get('export') or {}).get('xattrs') or {}))" "$LAB_JSON")
FX_XPY='
import json, os, sys
root, decl = sys.argv[1], json.loads(sys.argv[2])
for name, want in decl.items():
    p = os.path.join(root, name)
    try:
        have = os.listxattr(p)
    except OSError:
        continue
    for k in have:
        if k not in want:
            try:
                os.removexattr(p, k)
            except OSError:
                pass
    for k, v in want.items():
        try:
            os.setxattr(p, k, str(v).encode())
        except OSError:
            pass
'
FX_MODES=$(python3 -c "import json,sys;print(json.dumps((json.load(open(sys.argv[1])).get('export') or {}).get('modes') or {}))" "$LAB_JSON")
FX_MPY='
import json, os, sys
root, decl = sys.argv[1], json.loads(sys.argv[2])
for name, spec in decl.items():
    mode, _, own = str(spec).partition(" ")
    uid, _, gid = own.partition(":")
    p = os.path.join(root, name)
    if not os.path.exists(p):
        open(p, "a").close()
        print(f"made {name}")
    st = os.stat(p)
    if oct(st.st_mode & 0o7777) != oct(int(mode, 8)):
        os.chmod(p, int(mode, 8)); print(f"chmod {name} {mode}")
    if uid and gid and (st.st_uid, st.st_gid) != (int(uid), int(gid)):
        os.chown(p, int(uid), int(gid)); print(f"chown {name} {own}")
'
FX_TRUNC=$(python3 - "$LAB_JSON" <<'PY'
import json, sys
e = (json.load(open(sys.argv[1])) or {}).get("export") or {}
pth = e.get("path") or ""
ns = sorted(set(filter(None, [e.get("file")]
                       + list((e.get("files") or {}).values()))))
print(" ".join(f"'{pth}/{n}'" for n in ns) if pth else "")
PY
)
  [ -n "$FX_PATH" ] || return 0
  srv "sudo find '$FX_PATH' -mindepth 1 -maxdepth 1 $FX_KEEP -exec rm -rf {} +"     </dev/null >/dev/null 2>&1 || true
  [ -n "$FX_TRUNC" ] && srv "sudo truncate -s 0 $FX_TRUNC"     </dev/null >/dev/null 2>&1 || true
  if [ -n "$FX_MODES" ] && [ "$FX_MODES" != "{}" ]; then
    _fxm=$(printf '%s' "$FX_MPY" | srv "sudo python3 - '$FX_PATH' '$FX_MODES'" 2>&1) \
      || echo "  !! fx_reset: could not put the fixture's permissions back - ${_fxm:-no reason given}" >&2
    [ -n "$_fxm" ] && echo "  put the fixture back as declared: $(printf '%s' "$_fxm" | tr '\n' ' ')"
  fi
  if [ -n "$FX_XDECL" ] && [ "$FX_XDECL" != "{}" ]; then
    _fxo=$(printf '%s' "$FX_XPY" | srv "sudo python3 - '$FX_PATH' '$FX_XDECL'" 2>&1)       || echo "  !! fx_reset: could not put the xattrs back - ${_fxo:-no reason given}" >&2
  fi
}


cld_reset() {
  srv "sudo sh -c '
    n=0
    for d in /var/lib/nfs/nfsdcld /var/lib/nfs/sm /var/lib/nfs/sm.bak; do
      [ -d \"\$d\" ] || continue
      n=\$((n + \$(find \"\$d\" -mindepth 1 | wc -l)))
      find \"\$d\" -mindepth 1 -delete 2>/dev/null
    done
    rm -f /var/lib/nfs/state /var/lib/nfs/rmtab 2>/dev/null
    echo \$n'" </dev/null 2>/dev/null | tr -d ' \r'
}
