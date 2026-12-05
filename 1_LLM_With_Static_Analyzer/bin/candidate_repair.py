#!/usr/bin/env python3
import argparse
import collections
import copy
import json
import os
import pathlib

import candidate_card


def _atomic(path, data):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    os.replace(tmp, path)


def _source(card):
    seen, rows = set(), []
    points = [card.get("trigger_point") or {}]
    points += list(card.get("path_gates") or [])
    for point in points:
        rel, line = point.get("file"), point.get("line")
        key = rel, line
        if key in seen or not rel or not isinstance(line, int):
            continue
        seen.add(key)
        p = candidate_card.SRC / rel
        try:
            lines = p.read_text(errors="replace").splitlines()
        except OSError:
            continue
        lo, hi = max(1, line - 4), min(len(lines), line + 4)
        rows.append({"file": rel, "around": line,
                     "lines": [{"line": n, "text": lines[n - 1]}
                               for n in range(lo, hi + 1)]})
    return rows


def prepare(hdir, out, agents):
    hdir, out = pathlib.Path(hdir), pathlib.Path(out)
    audit = []
    for agent in agents:
        for src in sorted((hdir / agent).glob("b*.json")):
            data = json.loads(src.read_text())
            normalized = copy.deepcopy(data)
            invalid = []
            for i, card in enumerate(normalized.get("findings") or []):
                review = candidate_card.review(card)
                row = {"agent": agent, "file": src.name, "finding": i, **review}
                audit.append(row)
                policy = any(e.startswith("[remote_only_policy]")
                             for e in review["errors"])
                if review["errors"] and not policy:
                    invalid.append({"finding": i, "errors": review["errors"],
                                    "source": _source(card)})
            _atomic(out / "normalized" / agent / src.name, normalized)
            if invalid:
                prompt = out / "prompts" / agent / f"{src.stem}.md"
                prompt.parent.mkdir(parents=True, exist_ok=True)
                prompt.write_text(
                    "Repair only the invalid candidate-card fields in this lens response. "
                    "Keep bundle_id, agent, result, lookups, refuted rows, finding order, "
                    "hypotheses and trigger_point unchanged. Do not add or remove findings. "
                    "Do not remove any declared non_remote_premises. Return the complete "
                    "hunt-schema JSON object. The structured non_remote_premises array, not free "
                    "prose, declares excluded premises.\n\n## Machine errors and source\n```json\n"
                    + json.dumps(invalid, ensure_ascii=False, indent=2)
                    + "\n```\n\n## Response to repair\n```json\n"
                    + json.dumps(normalized, ensure_ascii=False, indent=2) + "\n```\n",
                    encoding="utf-8")
    text = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in audit)
    (out / "review.jsonl").parent.mkdir(parents=True, exist_ok=True)
    (out / "review.jsonl").write_text(text, encoding="utf-8")
    return audit


def apply(hdir, out, agents):
    hdir, out = pathlib.Path(hdir), pathlib.Path(out)
    reviews = [json.loads(line) for line in (out / "review.jsonl").read_text().splitlines()
               if line.strip()]
    summary = {"cards": len(reviews), "corrections": collections.Counter(),
               "warnings": collections.Counter(), "initial_rejections": collections.Counter(),
               "repairs": {"attempted": 0, "succeeded": 0, "failed": 0,
                           "cards_adopted": 0, "cards_failed": 0},
               "final_rejections": collections.Counter()}
    for row in reviews:
        for change in row["corrections"]:
            summary["corrections"][change.get("kind") or "other"] += 1
        for warning in row["warnings"]:
            summary["warnings"][warning.split("]", 1)[0].lstrip("[")] += 1
        for error in row["errors"]:
            summary["initial_rejections"][error.split("]", 1)[0].lstrip("[")] += 1
    applied_rows = []
    for agent in agents:
        for normal in sorted((out / "normalized" / agent).glob("*.json")):
            chosen = json.loads(normal.read_text())
            repair = out / "calls" / agent / normal.name
            prompt = out / "prompts" / agent / f"{normal.stem}.md"
            applied = {"agent": agent, "file": normal.name,
                       "attempted": prompt.is_file(), "succeeded": False,
                       "adopted": [], "rejected": []}
            if prompt.is_file():
                summary["repairs"]["attempted"] += 1
                if repair.is_file() and repair.stat().st_size:
                    try:
                        candidate = json.loads(repair.read_text())
                        same = (candidate.get("bundle_id") == chosen.get("bundle_id")
                                and candidate.get("agent") == chosen.get("agent")
                                and len(candidate.get("findings") or []) ==
                                len(chosen.get("findings") or []))
                    except (AttributeError, ValueError):
                        same, candidate = False, {}
                    adopted = 0
                    if same:
                        repaired = candidate.get("findings") or []
                        for i, (before, after) in enumerate(zip(
                                chosen.get("findings") or [], repaired)):
                            before_review = candidate_card.review(before)
                            if not before_review["errors"]:
                                continue
                            if before.get("non_remote_premises"):
                                applied["rejected"].append(
                                    {"finding": i, "why": "policy rejection is not repairable"})
                                continue
                            after_review = candidate_card.review(after)
                            immutable_ok = after.get("trigger_point") == before.get("trigger_point")
                            premise_ok = set(before.get("non_remote_premises") or []).issubset(
                                set(after.get("non_remote_premises") or []))
                            if after_review["errors"] or not immutable_ok or not premise_ok:
                                why = list(after_review["errors"])
                                if not immutable_ok:
                                    why.append("repair changed trigger_point")
                                if not premise_ok:
                                    why.append("repair removed a declared non_remote_premise")
                                applied["rejected"].append({"finding": i, "why": why})
                                summary["repairs"]["cards_failed"] += 1
                                continue
                            chosen["findings"][i] = after
                            applied["adopted"].append(i)
                            summary["repairs"]["cards_adopted"] += 1
                            adopted += 1
                    if adopted:
                        summary["repairs"]["succeeded"] += 1
                        applied["succeeded"] = True
                    else:
                        summary["repairs"]["failed"] += 1
                else:
                    summary["repairs"]["failed"] += 1
            for card in chosen.get("findings") or []:
                for error in candidate_card.review(card)["errors"]:
                    summary["final_rejections"][error.split("]", 1)[0].lstrip("[")] += 1
            _atomic(hdir / agent / normal.name, chosen)
            applied_rows.append(applied)
    for key in ("corrections", "warnings", "initial_rejections", "final_rejections"):
        summary[key] = dict(sorted(summary[key].items()))
    _atomic(out / "summary.json", summary)
    (out / "applied.jsonl").write_text("".join(
        json.dumps(row, ensure_ascii=False) + "\n" for row in applied_rows),
        encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return summary


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=("prepare", "apply"))
    ap.add_argument("hdir")
    ap.add_argument("out")
    ap.add_argument("agents", nargs="+", default=("memory", "lifetime", "concurrency"))
    a = ap.parse_args(argv)
    if a.command == "prepare":
        prepare(a.hdir, a.out, a.agents)
    else:
        apply(a.hdir, a.out, a.agents)


if __name__ == "__main__":
    main()
