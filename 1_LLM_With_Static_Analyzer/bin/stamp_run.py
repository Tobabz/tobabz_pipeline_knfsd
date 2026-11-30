#!/usr/bin/env python3
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import provenance

a = argparse.ArgumentParser()
a.add_argument("--out", required=True)
a.add_argument("--stage", required=True)
a.add_argument("--label", default="experiment")
a.add_argument("--in-dir", dest="in_dir", default=None)
a.add_argument("--retro", default=None,
               help="stamp a run that already happened, after the fact. Write the reason. It is refused for good")
for k in ("model", "effort", "cyber", "agent"):
    a.add_argument(f"--{k}", default=None)
n = a.parse_args()

label = n.label
src = None
if n.in_dir:
    src = provenance.read(n.in_dir)
    src_label = (src or {}).get("label", "experiment")
    if src_label != "production" and label == "production":
        print(f"[label drop] the input is label={src_label!r}, so the output stays experiment too")
        label = "experiment"

if n.retro:
    d = provenance.retro_stamp(n.out, n.stage, n.retro)
    print(f"[after the fact] label={d['label']}  builder={d['builder']} - it can never go into the pool")
    raise SystemExit(0)

template_usage = dict((src or {}).get("template_usage") or {})
reuse = pathlib.Path(n.out) / "reuse.jsonl"
if reuse.is_file():
    for line in reuse.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("prompt") and row.get("template_used"):
            template_usage[row["prompt"]] = row["template_used"]

d = provenance.stamp(
    n.out,
    n.stage,
    label,
    model=n.model,
    effort=n.effort,
    cyber_access=n.cyber,
    agent=n.agent,
    input_dir=n.in_dir,
    template_version=(src or {}).get("template_version"),
    template_hash=(src or {}).get("template_hash"),
    template_fragments={p: u.get("fragment_ids", []) for p, u in template_usage.items()},
    template_usage=template_usage or None,
)
print(f"label={d['label']}  builder={d['builder']}  map={d['map_version']}")
