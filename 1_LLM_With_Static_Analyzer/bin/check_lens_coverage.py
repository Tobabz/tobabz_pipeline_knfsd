#!/usr/bin/env python3
import collections
import json
import os
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
ags = sys.argv[2:]
bundles = sorted(p.stem for p in (out / "bundles").glob("b*.md"))
missing = []
att = collections.Counter()
lost = collections.Counter()
per_agent = collections.Counter()
for agent in ags:
    d = out / "hunt" / agent
    failures = d / "failures.jsonl"
    rows = [json.loads(line) for line in failures.open()] if failures.exists() else []
    last = {}
    for row in rows:
        att[row.get("kind") or "other"] += 1
        last[row["prompt"]] = row.get("kind") or "other"
    for bundle in bundles:
        if not (d / f"{bundle}.json").exists():
            missing.append((agent, bundle, last.get(bundle)))
            per_agent[agent] += 1
            lost[last.get(bundle) or "not recorded"] += 1
total = len(bundles) * len(ags)
calls = total - len(missing) + sum(att.values())
pct = lambda k, n: f"{100 * k / max(n, 1):.1f}%"
print(f"  expected {total} (bundles {len(bundles)} x lenses {len(ags)}), "
      f"missing {len(missing)} {pct(len(missing), total)}")
if att:
    print(f"  {sum(att.values())} failed tries out of {calls} calls: {dict(att)}")
    print(f"    refused by the security filter {att['cyber_filter']} / {calls} = "
          f"{pct(att['cyber_filter'], calls)}  (including the ones a retry saved)")
if missing:
    print(f"  the reasons for the {len(missing)} bundle x lens lost for good: {dict(lost)}")
    print(f"    of those, the security filter {lost['cyber_filter']} = "
          f"{pct(lost['cyber_filter'], total)} of coverage lost")
    print(f"  missing per lens {dict(per_agent)}")
for agent, bundle, how in missing[:20]:
    print(f"    {agent}/{bundle}  {how or 'not recorded'}")
if len(missing) > 20:
    print(f"    ... and {len(missing) - 20} more")
silent = sum(not row[2] for row in missing)
if silent:
    print(f"  !! {silent} missing with nothing recorded - that is a silent loss")
    raise SystemExit(1)
cap = float(os.environ.get("MAX_OTHER_PCT", "0"))
other = sum(v for k, v in lost.items() if k != "cyber_filter")
if total and 100.0 * other / total > cap:
    print(f"  !! what was lost for a reason other than the security filter is "
          f"{other}/{total} = {pct(other, total)}, over the {cap}% limit")
    raise SystemExit(1)
if missing:
    print("  missing with something recorded passes - that bundle x lens stays 'not looked at'")
