#!/usr/bin/env python3
"""Build the declared control execution shared by sanitizer and leak oracles."""
import argparse
import copy
import json
import pathlib
import sys


CONTROL_KINDS = ("sanitizer", "leak")


def like(cur, value):
    if isinstance(cur, (list, dict)) and isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return value
        return parsed if isinstance(parsed, type(cur)) else value
    if isinstance(cur, bool):
        return value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1")
    if isinstance(cur, int) and isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            return value
    if isinstance(cur, float) and isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return value
    if isinstance(cur, str) and isinstance(value, (int, float)):
        return str(value)
    return value


def ctl_map(control, key, namekey):
    value = (control or {}).get(key)
    if isinstance(value, list):
        return {str((row or {}).get(namekey)): (row or {}).get("value")
                for row in value if isinstance(row, dict) and row.get(namekey)}
    return dict(value or {})


def controls_of(harness):
    out = []
    for oracle in harness.get("oracle") or []:
        if (oracle.get("kind") or "") not in CONTROL_KINDS:
            continue
        control = oracle.get("control") or {}
        if not control or not (ctl_map(control, "args", "path")
                               or ctl_map(control, "slots", "name")
                               or control.get("repeat") is not None):
            continue
        out.append(oracle)
    return out


def control_absent(harness):
    out = []
    for oracle in harness.get("oracle") or []:
        if (oracle.get("kind") or "") not in CONTROL_KINDS:
            continue
        control = oracle.get("control") or {}
        if control.get("cannot") and not (ctl_map(control, "args", "path")
                                           or ctl_map(control, "slots", "name")):
            out.append({"kind": oracle.get("kind"),
                        "why": str(control.get("cannot"))[:300]})
    return out


def control_seed(harness, seed):
    out = copy.deepcopy(seed)
    what = []
    for oracle in controls_of(harness):
        control = oracle.get("control") or {}
        step = int(control.get("step", oracle.get("step") or 0))
        for path, value in ctl_map(control, "args", "path").items():
            steps = out.setdefault("steps", [])
            while len(steps) <= step:
                steps.append({"args": {}})
            current = (steps[step].get("args") or {}).get(path)
            normal = like(current, value)
            steps[step].setdefault("args", {})[path] = normal
            what.append(f"steps[{step}].{path} = {normal!r} (a normal value"
                        + (f", originally {current!r}" if current is not None
                           else ", a field that was not in the seed") + ")")
        for name, value in ctl_map(control, "slots", "name").items():
            current = (out.get("slots") or {}).get(name)
            out.setdefault("slots", {})[name] = like(current, value)
            what.append(f"slots.{name} = {value!r} (a normal value, originally {current!r})")
    out["_control"] = {
        "what": what,
        "why": [((oracle.get("control") or {}).get("why") or "")
                for oracle in controls_of(harness)],
    }
    return out, what


def control_harness(harness):
    out = copy.deepcopy(harness)
    what = []
    for oracle in controls_of(harness):
        control = oracle.get("control") or {}
        if control.get("repeat") is None:
            continue
        step = int(control.get("step", oracle.get("step") or 0))
        steps = out.get("steps") or []
        if not (0 <= step < len(steps)):
            continue
        current = int(steps[step].get("repeat") or 1)
        steps[step]["repeat"] = int(control["repeat"])
        what.append(f"steps[{step}].repeat = {int(control['repeat'])} "
                    f"(a normal value, originally {current})")
    return (out if what else None), what


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--has-control", metavar="HARNESS")
    parser.add_argument("--control-seed", nargs=3,
                        metavar=("HARNESS", "SEED", "OUT"))
    parser.add_argument("--control-harness", nargs=2,
                        metavar=("HARNESS", "OUT"))
    args = parser.parse_args(argv[1:])

    def load(path):
        return json.loads(pathlib.Path(path).read_text(errors="replace"))

    if args.control_harness:
        harness, what = control_harness(load(args.control_harness[0]))
        if harness is None:
            return 1
        pathlib.Path(args.control_harness[1]).write_text(
            json.dumps(harness, ensure_ascii=False, indent=1) + "\n")
        print("  " + " · ".join(what))
        return 0
    if args.has_control:
        return 0 if controls_of(load(args.has_control)) else 1
    if args.control_seed:
        harness, seed = load(args.control_seed[0]), load(args.control_seed[1])
        if not controls_of(harness):
            print("there is no declared control", file=sys.stderr)
            return 1
        out, what = control_seed(harness, seed)
        hwhat = control_harness(harness)[1]
        pathlib.Path(args.control_seed[2]).write_text(
            json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        for row in what + hwhat:
            print(f"  control: {row}")
        return 0 if (what or hwhat) else 1
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
