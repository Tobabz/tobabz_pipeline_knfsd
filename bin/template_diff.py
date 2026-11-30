#!/usr/bin/env python3
"""Compare a round's triage template and verify how stage 1 used it."""
import argparse
import difflib
import json
import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
S1BIN = ROOT / "1_LLM_With_Static_Analyzer/bin"
sys.path.insert(0, str(S1BIN))
import triage_template

SLOTS = ("relations", "example", "pitfalls")


class DiffError(RuntimeError):
    pass


def _json(path):
    path = pathlib.Path(path)
    if not path.is_file():
        raise DiffError(f"required input is missing: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise DiffError(f"cannot read JSON {path}: {e}") from e
    if not isinstance(data, dict):
        raise DiffError(f"expected a JSON object: {path}")
    return data


def _jsonl(path, required=True):
    path = pathlib.Path(path)
    if not path.is_file():
        if required:
            raise DiffError(f"required input is missing: {path}")
        return []
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError as e:
            raise DiffError(f"cannot read JSON {path}:{n}: {e}") from e
        if not isinstance(row, dict):
            raise DiffError(f"expected a JSON object at {path}:{n}")
        rows.append(row)
    return rows


def _atomic(path, text):
    path = pathlib.Path(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _version(value):
    value = str(value or "")
    if not value.startswith("v") or not value[1:].isdigit():
        raise DiffError(f"template version is not vN: {value!r}")
    return int(value[1:])


def _template(path):
    path = pathlib.Path(path)
    try:
        manifest = triage_template.verify(path)
    except (OSError, ValueError) as e:
        raise DiffError(str(e)) from e
    return {
        "manifest": manifest,
        "slots": _json(path / "slots.json"),
        "focus": _json(path / "focus.json"),
    }


def _commands(history, fragment_id, after_version):
    rows = []
    for row in history:
        if row.get("slot") != "focus":
            continue
        if row.get("created_id") != fragment_id and row.get("target_id") != fragment_id:
            continue
        if _version(row.get("version")) <= after_version:
            continue
        rows.append({
            "command_id": f"round-{row.get('round')}#edit-{row.get('index')}",
            "round": row.get("round"), "version": row.get("version"),
            "index": row.get("index"), "op": row.get("op"),
            "evidence_ids": row.get("evidence_ids") or [],
        })
    return rows


def _focus_row(kind, row, commands):
    evidence = []
    for command in commands:
        for evidence_id in command["evidence_ids"]:
            if evidence_id not in evidence:
                evidence.append(evidence_id)
    if not evidence:
        evidence = list(row.get("evidence_ids") or row.get("retire_evidence_ids") or [])
    return {
        "kind": kind, "id": row.get("id"), "file": row.get("file"),
        "evidence_ids": evidence, "meta_commands": commands,
        "text": row.get("text", ""),
    }


def _focus_diff(base, current, history, base_version):
    before = {row["id"]: row for row in base.get("fragments") or []}
    now = {row["id"]: row for row in current.get("fragments") or []}
    was_retired = {row["id"]: row for row in base.get("retired") or []}
    retired = {row["id"]: row for row in current.get("retired") or []}
    out = {"added": [], "revised": [], "retired": []}
    errors = []
    for fragment_id, row in sorted(now.items()):
        if fragment_id not in before:
            commands = _commands(history, fragment_id, base_version)
            out["added"].append(_focus_row("added", row, commands))
            if fragment_id not in was_retired and not commands:
                errors.append(f"focus fragment {fragment_id} was added without a meta command")
        elif any(before[fragment_id].get(key) != row.get(key)
                 for key in ("file", "text", "evidence_ids", "suspect_class", "revised_in")):
            commands = _commands(history, fragment_id, base_version)
            out["revised"].append(_focus_row("revised", row, commands))
            if not commands:
                errors.append(f"focus fragment {fragment_id} was revised without a meta command")
    for fragment_id, row in sorted(retired.items()):
        if fragment_id not in was_retired:
            commands = _commands(history, fragment_id, base_version)
            out["retired"].append(_focus_row("retired", row, commands))
            if not commands:
                errors.append(f"focus fragment {fragment_id} was retired without a meta command")
    for fragment_id in sorted(set(before) - set(now) - set(retired)):
        errors.append(f"focus fragment {fragment_id} disappeared without a retired record")
    return out, errors


def _comparison(label, round_number, base, current, history):
    base_manifest = base["manifest"]
    base_version = _version(base_manifest.get("template_version"))
    slots = {}
    for name in SLOTS:
        before = str((base["slots"].get(name) or {}).get("text") or "")
        after = str((current["slots"].get(name) or {}).get("text") or "")
        slots[name] = {
            "changed": before != after,
            "diff": "\n".join(difflib.unified_diff(
                before.splitlines(), after.splitlines(),
                fromfile=f"{label}/{name}", tofile=f"current/{name}", lineterm="")),
        }
    focus, errors = _focus_diff(base["focus"], current["focus"], history, base_version)
    return {
        "baseline": label, "round": round_number,
        "template_version": base_manifest.get("template_version"),
        "template_hash": base_manifest.get("template_hash"),
        "slots": slots, "focus": focus,
    }, errors


def _reuse_rows(path):
    rows = _jsonl(path, required=False)
    out = {}
    for row in rows:
        prompt = row.get("prompt")
        if not isinstance(prompt, str) or not prompt:
            raise DiffError(f"{path}: every reuse row needs prompt")
        if prompt in out:
            raise DiffError(f"{path}: duplicate reuse prompt {prompt}")
        out[prompt] = row
    return out


def _application(rd, current):
    manifest_rows = _jsonl(rd / "1_llm/triage_prompts/manifest.jsonl")
    run = _json(rd / "1_llm/triage/run.json")
    usage = run.get("template_usage")
    if not manifest_rows or not isinstance(usage, dict) or not usage:
        raise DiffError("triage prompt manifest or triage.run template_usage is empty")
    by_prompt = {}
    errors = []
    for row in manifest_rows:
        prompt, filename = row.get("prompt"), row.get("file")
        if not isinstance(prompt, str) or not isinstance(filename, str):
            raise DiffError("every triage prompt manifest row needs prompt and file")
        if prompt in by_prompt:
            raise DiffError(f"duplicate triage prompt in manifest: {prompt}")
        by_prompt[prompt] = row
    if set(by_prompt) != set(usage):
        missing = sorted(set(by_prompt) - set(usage))
        extra = sorted(set(usage) - set(by_prompt))
        errors.append(f"triage template_usage prompt set differs: missing={missing}, extra={extra}")

    tm = current["manifest"]
    focus = {row["id"]: row for row in current["focus"].get("fragments") or []}
    expected_by_file = {}
    for fragment_id, row in focus.items():
        expected_by_file.setdefault(row["file"], []).append(fragment_id)
    for ids in expected_by_file.values():
        ids.sort()
    reuse = _reuse_rows(rd / "1_llm/triage/reuse.jsonl")
    prompts = []
    foreign = []
    versions = set()
    used_by_fragment = {fragment_id: [] for fragment_id in focus}
    for prompt, row in sorted(by_prompt.items()):
        filename = row["file"]
        actual = usage.get(prompt)
        if not isinstance(actual, dict):
            errors.append(f"{prompt}: template usage is missing or not an object")
            actual = {}
        reused = prompt in reuse
        version = actual.get("template_version")
        if isinstance(version, str):
            versions.add(version)
        expected_ids = expected_by_file.get(filename, [])
        actual_ids = actual.get("fragment_ids")
        if not isinstance(actual_ids, list) or not all(isinstance(x, str) for x in actual_ids):
            errors.append(f"{prompt}: fragment_ids is not a string array")
            actual_ids = []
        if sorted(actual_ids) != expected_ids:
            errors.append(f"{prompt}: used focus {sorted(actual_ids)}, expected {expected_ids}")
        for fragment_id in actual_ids:
            target = (focus.get(fragment_id) or {}).get("file")
            if target != filename:
                foreign.append({"prompt": prompt, "file": filename,
                                "fragment_id": fragment_id, "target_file": target})
            elif fragment_id in used_by_fragment:
                used_by_fragment[fragment_id].append(prompt)
        for key, expected in (("template_version", tm["template_version"]),
                              ("template_hash", tm["template_hash"]),
                              ("agents_hash", tm["agents_hash"])):
            if row.get(key) != expected:
                errors.append(f"{prompt}: prompt manifest {key}={row.get(key)!r}, expected {expected!r}")
            if not reused and actual.get(key) != expected:
                errors.append(f"{prompt}: triage used {key}={actual.get(key)!r}, expected {expected!r}")
        if sorted(row.get("fragment_ids") or []) != expected_ids:
            errors.append(f"{prompt}: generated prompt focus differs from the frozen template")
        if reused and reuse[prompt].get("template_used") != actual:
            errors.append(f"{prompt}: reuse record and triage template_usage differ")
        prompts.append({
            "prompt": prompt, "file": filename, "template_version": version,
            "fragment_ids": actual_ids, "reused": reused,
            "reused_from_template_version": version if reused else None,
        })
    if foreign:
        errors.append(f"{len(foreign)} focus fragment use(s) appeared in a non-target file")
    fresh_versions = {row["template_version"] for row in prompts if not row["reused"]}
    if len(fresh_versions) > 1:
        errors.append("fresh triage prompts mixed template versions: "
                      f"{sorted(map(str, fresh_versions))}")

    focus_rows = []
    for fragment_id, row in sorted(focus.items()):
        expected_prompts = sorted(p for p, m in by_prompt.items() if m["file"] == row["file"])
        used_prompts = sorted(used_by_fragment[fragment_id])
        if used_prompts != expected_prompts:
            errors.append(f"{fragment_id}: used by {used_prompts}, expected {expected_prompts}")
        focus_rows.append({
            "id": fragment_id, "file": row["file"],
            "evidence_ids": row.get("evidence_ids") or [],
            "prompt_count": len(used_prompts), "prompts": used_prompts,
        })
    return {
        "pass": not errors, "errors": errors,
        "expected_template_version": tm["template_version"],
        "template_versions": sorted(versions),
        "all_prompts_same_template_version": len(versions) == 1,
        "all_fresh_prompts_use_round_version": fresh_versions <= {tm["template_version"]},
        "prompts": prompts, "focus": focus_rows,
        "foreign_fragment_uses": foreign,
        "reused_prompts": [row for row in prompts if row["reused"]],
    }


def _cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def _markdown(report):
    tm = report["template"]
    app = report["application"]
    lines = [
        f"# Round {report['round']} triage template", "",
        "## Template", "",
        "| Version | Hash | Skeleton hash | Same skeleton as v0 |",
        "|---|---|---|---|",
        f"| {tm['version']} | {tm['hash']} | {tm['skeleton_hash']} | "
        f"{'yes' if tm['skeleton_matches_v0'] else 'NO'} |", "",
    ]
    for comparison in report["comparisons"]:
        lines += [f"## Compared with {comparison['baseline']}", "",
                  f"Baseline: `{comparison['template_version']}` "
                  f"`{comparison['template_hash']}`", ""]
        for name in SLOTS:
            slot = comparison["slots"][name]
            lines += [f"### {name} — {'changed' if slot['changed'] else 'unchanged'}", ""]
            if slot["diff"]:
                lines += ["```diff", slot["diff"], "```", ""]
        lines += ["### Focus changes", "",
                  "| Change | Fragment | File | Evidence IDs | Meta commands |",
                  "|---|---|---|---|---|"]
        changes = [row for kind in ("added", "revised", "retired")
                   for row in comparison["focus"][kind]]
        if changes:
            for row in changes:
                commands = ", ".join(x["command_id"] for x in row["meta_commands"])
                lines.append(f"| {row['kind']} | {_cell(row['id'])} | {_cell(row['file'])} | "
                             f"{_cell(', '.join(row['evidence_ids']))} | {_cell(commands)} |")
        else:
            lines.append("| unchanged | — | — | — | — |")
        lines.append("")
    lines += ["## Triage application", "",
              f"Result: **{'PASS' if app['pass'] else 'FAIL'}**", "",
              f"All prompts used one version: **{str(app['all_prompts_same_template_version']).lower()}**  ",
              f"Versions seen: `{', '.join(app['template_versions'])}`", "",
              "| Prompt | File | Used version | Focus fragments | Reused answer |",
              "|---|---|---|---|---|"]
    for row in app["prompts"]:
        lines.append(f"| {_cell(row['prompt'])} | {_cell(row['file'])} | "
                     f"{_cell(row['template_version'])} | "
                     f"{_cell(', '.join(row['fragment_ids']))} | "
                     f"{'yes' if row['reused'] else 'no'} |")
    lines += ["", "### Focus application", "",
              "| Fragment | Target file | Evidence IDs | Included prompt count |",
              "|---|---|---|---|"]
    for row in app["focus"]:
        lines.append(f"| {_cell(row['id'])} | {_cell(row['file'])} | "
                     f"{_cell(', '.join(row['evidence_ids']))} | {row['prompt_count']} |")
    if app["reused_prompts"]:
        lines += ["", "### Reused answers", "",
                  "| Prompt | File | Previous template |", "|---|---|---|"]
        for row in app["reused_prompts"]:
            lines.append(f"| {_cell(row['prompt'])} | {_cell(row['file'])} | "
                         f"{_cell(row['reused_from_template_version'])} |")
    if report["errors"]:
        lines += ["", "## Blocking mismatches", ""]
        lines += [f"- {error}" for error in report["errors"]]
    return "\n".join(lines) + "\n"


def run(round_dir):
    rd = pathlib.Path(round_dir).resolve()
    state = _json(rd / "round.json")
    number = state.get("round")
    if not isinstance(number, int) or number < 1:
        raise DiffError("round.json needs an integer round >= 1")
    current = _template(rd / "template")
    with tempfile.TemporaryDirectory() as td:
        v0_dir = pathlib.Path(td) / "v0"
        triage_template.prepare(v0_dir)
        v0 = _template(v0_dir)
    history_path = rd.parent / f"round-{number - 1}/meta/history.jsonl"
    history = _jsonl(history_path, required=False) if number > 1 else []
    comparisons = []
    errors = []
    comparison, found = _comparison("v0", None, v0, current, history)
    comparisons.append(comparison)
    errors.extend(found)
    if number > 1:
        previous = _template(rd.parent / f"round-{number - 1}/template")
        comparison, found = _comparison(
            "previous_round", number - 1, previous, current, history)
        comparisons.append(comparison)
        errors.extend(found)
    application = _application(rd, current)
    errors.extend(application["errors"])
    manifest = current["manifest"]
    skeleton_same = manifest["skeleton_hash"] == v0["manifest"]["skeleton_hash"]
    if not skeleton_same:
        errors.append("the frozen skeleton hash differs from v0")
    application["pass"] = not errors
    report = {
        "format_version": 1, "round": number,
        "template": {
            "version": manifest["template_version"], "hash": manifest["template_hash"],
            "skeleton_hash": manifest["skeleton_hash"],
            "v0_skeleton_hash": v0["manifest"]["skeleton_hash"],
            "skeleton_matches_v0": skeleton_same,
        },
        "comparisons": comparisons, "application": application, "errors": errors,
    }
    _atomic(rd / "template/diff.json", json.dumps(
        report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    _atomic(rd / "template/diff.md", _markdown(report))
    if errors:
        print(f"\n!!! TRIAGE TEMPLATE APPLICATION FAILED ({len(errors)} mismatch(es)) !!!")
        for error in errors:
            print(f"  !! {error}")
        raise DiffError("triage template comparison or application check failed")
    print(f"template diff/application PASS: round {number} {manifest['template_version']} "
          f"({len(application['prompts'])} prompts, "
          f"{len(application['reused_prompts'])} reused)")
    print(f"→ {rd / 'template/diff.md'}")
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("round_dir")
    args = ap.parse_args(argv)
    try:
        run(args.round_dir)
    except (DiffError, OSError, ValueError) as e:
        print(f"!! template diff: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
