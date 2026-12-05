#!/usr/bin/env python3

import argparse
import json
import pathlib
import sys


PASS_GATES = {"pass", "order_unconfirmed"}


def response_pattern(run):
    if not isinstance(run, dict) or run.get("run") != "ok":
        return None
    pattern = []
    for step in run.get("steps") or []:
        statuses = step.get("statuses")
        if not isinstance(statuses, list):
            return None
        pattern.append((step.get("i"), tuple(statuses)))
    return tuple(pattern) or None


def trigger_hits(observation):
    direct = sum(len(events) for events in (observation.get("probes") or {}).values()
                 if isinstance(events, list))
    judged = 0
    for oracle in observation.get("oracles") or []:
        try:
            judged += int((((oracle.get("observed") or {}).get("probe") or {}).get("n")) or 0)
        except (AttributeError, TypeError, ValueError):
            pass
    return max(direct, judged)


def reconcile(run, s3_run=None, hits=0, rpc_alive=False):
    out = dict(run)
    bases = []
    if run.get("drove_path"):
        bases.append("runner_expect_reply")

    s3_match = False
    rpc_required = False
    if run.get("s3_gate") in PASS_GATES and s3_run:
        now = response_pattern(run)
        before = response_pattern(s3_run)
        s3_match = now is not None and now == before
        rpc_required = bool(s3_match and not any(
            status is not None for _step, statuses in now for status in statuses))
        if s3_match and (not rpc_required or rpc_alive):
            bases.append("s3_response_match")

    if hits > 0:
        bases.append("trigger_observation")

    out["s3_response_match"] = s3_match
    out["s3_response_requires_rpc"] = rpc_required
    out["trigger_observation_hits"] = int(hits)
    out["s4_drove_path"] = bool(bases)
    out["s4_drove_basis"] = bases
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--s3", type=pathlib.Path)
    ap.add_argument("--trigger-hits", type=int, default=0)
    ap.add_argument("--rpc-alive", action="store_true")
    ap.add_argument("--count-hits", type=pathlib.Path)
    args = ap.parse_args(argv)
    if args.count_hits:
        print(trigger_hits(json.loads(args.count_hits.read_text())))
        return 0
    run = json.load(sys.stdin)
    s3 = json.loads(args.s3.read_text()) if args.s3 and args.s3.is_file() else None
    json.dump(reconcile(run, s3, args.trigger_hits, args.rpc_alive),
              sys.stdout, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
