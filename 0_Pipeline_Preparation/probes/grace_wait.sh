#!/usr/bin/env bash
grace_wait() {
  local line gstart gsecs up need
  line=$(srv "dmesg | sed -nE 's/^\[ *([0-9]+)\.[0-9]+\] NFSD: starting ([0-9]+)-second grace period.*/\1 \2/p' | tail -1" \
         </dev/null 2>/dev/null | tr -d '\r')
  up=$(srv "cut -d. -f1 /proc/uptime" </dev/null 2>/dev/null | tr -d ' \r')
  [ -n "${up:-}" ] || return 0
  if [ -n "$line" ]; then
    gstart=${line%% *}; gsecs=${line##* }
    need=$(( gstart + gsecs + 3 - up ))
  else
    need=$(( ${GRACE_S:-95} - up ))
  fi
  if [ "$need" -gt 0 ]; then
    echo "  waiting ${need} s for grace (nfsd started a ${gsecs:-?} s grace at ${gstart:-?} s "\
"· uptime is now ${up} s)"
    sleep "$need"
  fi
}
