#!/usr/bin/env python3
"""Run one post-round meta edit pass and materialize the next triage template."""
import argparse
import collections
import copy
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
S1 = ROOT / "1_LLM_With_Static_Analyzer"
S1BIN = S1 / "bin"
sys.path.insert(0, str(S1BIN))
import provenance
import triage_template

OPS = frozenset(("add", "revise", "retire"))
SLOTS = frozenset(("relations", "example", "focus", "pitfalls"))
CLASSES = frozenset(("memory", "lifetime", "concurrency"))
EDIT_KEYS = frozenset(("op", "slot", "scope", "target_id", "text",
                       "evidence_ids", "suspect_class"))
EDIT_TEXT_MAX = 1200
GLOBAL_SLOT_MAX = 8000
FOCUS_FRAGMENT_MAX = 1200
FOCUS_TOTAL_MAX = 12000
FOCUS_GAP_MIN = 3
GAP_TOP_PER_FILE_CLASS = 8
VERSION_RE = re.compile(r"^v([0-9]+)$")


class MetaError(RuntimeError):
    pass


class RetryableMetaError(MetaError):
    pass


def _atomic(path, text):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _canonical(data):
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _json(path):
    path = pathlib.Path(path)
    if not path.is_file():
        raise MetaError(f"required input is missing: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise MetaError(f"cannot read JSON {path}: {e}") from e
    if not isinstance(data, dict):
        raise MetaError(f"expected a JSON object: {path}")
    return data


def _jsonl(path, required=True):
    path = pathlib.Path(path)
    if not path.is_file():
        if required:
            raise MetaError(f"required input is missing: {path}")
        return []
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError as e:
            raise MetaError(f"cannot read JSON {path}:{n}: {e}") from e
        if not isinstance(row, dict):
            raise MetaError(f"expected a JSON object at {path}:{n}")
        out.append(row)
    return out


def _hash(path):
    return "sha256:" + hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()[:16]


def _version(data):
    value = data.get("template_version")
    match = VERSION_RE.fullmatch(str(value or ""))
    if not match:
        raise MetaError(f"template_version is not vN: {value!r}")
    return int(match.group(1))


def _previous_history(rd, number):
    if number <= 1:
        return []
    return _jsonl(rd.parent / f"round-{number - 1}/meta/history.jsonl", required=False)


def _ensure_tables(rd):
    meta = rd / "meta"
    if (meta / "conclusions.jsonl").is_file() and (meta / "s0_blanks.jsonl").is_file():
        return None
    p = subprocess.run(
        [sys.executable, ROOT / "bin/round_meta.py", rd], text=True, capture_output=True)
    if p.returncode:
        detail = (p.stderr or p.stdout).strip()
        suffix = f": {detail}" if detail else ""
        return f"round_meta.py failed with exit {p.returncode}{suffix}"
    if p.stdout:
        print(p.stdout, end="")
    return None


def _gap_summary(rows):
    groups = collections.defaultdict(list)
    for row in rows:
        for key in ("gap_id", "file", "function", "suspect_class", "s0_position"):
            if key not in row:
                raise MetaError(f"s0_blanks.jsonl row lacks {key}")
        groups[(row["file"], row["suspect_class"])].append(row)
    out = []
    for (filename, defect_class), items in sorted(groups.items()):
        score_counts = collections.Counter(
            int((row.get("s0_position") or {}).get("score") or 0) for row in items)
        top = sorted(items, key=lambda row: (
            -int((row.get("s0_position") or {}).get("score") or 0),
            row["function"], row["gap_id"]))[:GAP_TOP_PER_FILE_CLASS]
        out.append({
            "file": filename,
            "suspect_class": defect_class,
            "count": len(items),
            "s0_score_counts": {str(k): score_counts[k] for k in sorted(score_counts)},
            "top": [{"gap_id": row["gap_id"], "function": row["function"],
                     "line": row.get("line"), "s0_position": row["s0_position"]}
                    for row in top],
        })
    return out


def _parts_view(slots):
    out = copy.deepcopy(slots)
    for name in ("relations", "example", "pitfalls"):
        row = out[name]
        row.setdefault("parts", [{"id": row["id"], "text": row["text"],
                                  "active": True, "evidence_ids": [],
                                  "suspect_class": []}])
    return out


def _prompt(conclusions, gaps, slots, focus, history):
    return "\n".join([
        "# Improve the next triage template", "",
        "Return edit commands only. The rules and output schema are in AGENTS.md.",
        "Rows with `pipeline_cause: true` are pipeline causes, not template failures; do not",
        "use them alone to justify an edit. The complete S0-gap table stays on disk. The",
        "summary below exposes valid full-table gap IDs, and the machine validates every ID",
        "against the complete table. At least 3 S0-gap-backed focus fragments must be active",
        "after the edits.", "",
        "## Hypothesis conclusions (`conclusions.jsonl`)", "", "```jsonl",
        "\n".join(json.dumps(row, ensure_ascii=False) for row in conclusions), "```", "",
        "## Compact S0-gap summary (file × defect class, high-S0 functions first)", "",
        "```json", json.dumps(_gap_summary(gaps), ensure_ascii=False, indent=2), "```", "",
        "## Template used by this round (slots and focus fragments)", "", "```json",
        json.dumps({"slots": _parts_view(slots), "focus": focus},
                   ensure_ascii=False, indent=2), "```", "",
        "## Prior edit history", "", "```jsonl",
        "\n".join(json.dumps(row, ensure_ascii=False) for row in history) or "(none)",
        "```", "",
    ])


def _commands(data):
    if set(data) != {"edits"} or not isinstance(data.get("edits"), list):
        raise MetaError("the response must be exactly one object with an edits array")
    for i, edit in enumerate(data["edits"], 1):
        where = f"edits[{i}]"
        if not isinstance(edit, dict) or set(edit) != EDIT_KEYS:
            raise MetaError(f"{where}: fields differ from the edit-command schema")
        if edit["op"] not in OPS:
            raise MetaError(f"{where}: unknown op {edit['op']!r}")
        if edit["slot"] not in SLOTS:
            raise MetaError(f"{where}: unknown slot {edit['slot']!r}")
        if not isinstance(edit["scope"], str) or not edit["scope"]:
            raise MetaError(f"{where}: scope must be a nonempty string")
        if edit["target_id"] is not None and not isinstance(edit["target_id"], str):
            raise MetaError(f"{where}: target_id must be a string or null")
        if not isinstance(edit["text"], str) or len(edit["text"]) > EDIT_TEXT_MAX:
            raise MetaError(f"{where}: text exceeds {EDIT_TEXT_MAX} characters or is not a string")
        if (not isinstance(edit["evidence_ids"], list) or not edit["evidence_ids"]
                or not all(isinstance(x, str) and x for x in edit["evidence_ids"])):
            raise MetaError(f"{where}: evidence_ids must be a nonempty string array")
        classes = edit["suspect_class"]
        if (not isinstance(classes, list) or not classes or len(set(classes)) != len(classes)
                or not set(classes) <= CLASSES):
            raise MetaError(f"{where}: suspect_class must use only {sorted(CLASSES)}")
        if edit["op"] == "add" and edit["target_id"] is not None:
            raise MetaError(f"{where}: add requires target_id=null")
        if edit["op"] in ("revise", "retire") and not edit["target_id"]:
            raise MetaError(f"{where}: {edit['op']} requires target_id")
        if edit["op"] == "retire" and edit["text"]:
            raise MetaError(f"{where}: retire requires empty text")
        if edit["op"] != "retire" and not edit["text"].strip():
            raise MetaError(f"{where}: add/revise text is empty")
    return data["edits"]


def _active_parts(slots, name):
    row = slots[name]
    parts = row.get("parts")
    if parts is None:
        parts = [{"id": row["id"], "text": row["text"], "active": True,
                  "evidence_ids": [], "suspect_class": [], "created_in": "v0"}]
    if not isinstance(parts, list):
        raise MetaError(f"slots.json {name}.parts is not an array")
    return copy.deepcopy(parts)


def _apply(rd, number, slots, focus, edits, conclusions, gaps, prompt_files):
    current = _version(slots)
    if _version(focus) != current:
        raise MetaError("slots.json and focus.json versions differ")
    next_version = f"v{current + 1}"
    conclusion_ids = {row.get("hypothesis_id") for row in conclusions}
    gap_ids = {row.get("gap_id") for row in gaps}
    if None in conclusion_ids or None in gap_ids:
        raise MetaError("the two evidence tables contain a row without its stable ID")
    evidence_ids = conclusion_ids | gap_ids
    refuted = {row["hypothesis_id"]: set(row.get("suspect_class") or [])
               for row in conclusions if row.get("conclusion") == "lens_refuted"}

    new_slots, new_focus = copy.deepcopy(slots), copy.deepcopy(focus)
    parts = {name: _active_parts(new_slots, name)
             for name in ("relations", "example", "pitfalls")}
    fragments = copy.deepcopy(new_focus.get("fragments") or [])
    retired_focus = copy.deepcopy(new_focus.get("retired") or [])
    history = []

    def active_target(slot, target):
        if slot == "focus":
            hits = [row for row in fragments if row.get("id") == target]
        else:
            hits = [row for row in parts[slot]
                    if row.get("id") == target and row.get("active", True)]
        if len(hits) != 1:
            raise MetaError(f"target {target!r} is not one active ID in slot {slot}")
        return hits[0]

    for i, edit in enumerate(edits, 1):
        where = f"edits[{i}]"
        unknown = sorted(set(edit["evidence_ids"]) - evidence_ids)
        if unknown:
            raise MetaError(f"{where}: evidence IDs do not exist in this round: {unknown}")
        slot, op = edit["slot"], edit["op"]
        if slot == "focus":
            if edit["scope"] not in prompt_files:
                raise MetaError(f"{where}: focus file was not in this round's S1 prompts: "
                                f"{edit['scope']!r}")
        elif edit["scope"] != "global":
            raise MetaError(f"{where}: {slot} scope must be 'global'")
        if slot == "pitfalls":
            cited = set(edit["evidence_ids"]) & set(refuted)
            same_kind = max((sum(cls in refuted[eid] for eid in cited)
                             for cls in edit["suspect_class"]), default=0)
            if same_kind < 3:
                raise MetaError(f"{where}: pitfalls needs 3 same-kind distinct lens_refuted IDs, "
                                f"got {same_kind}")

        created_id = None
        if op == "add":
            created_id = f"{slot}.{next_version}.a{i:03d}"
            row = {"id": created_id, "text": edit["text"],
                   "evidence_ids": list(edit["evidence_ids"]),
                   "suspect_class": list(edit["suspect_class"]),
                   "created_in": next_version}
            if slot == "focus":
                fragments.append({**row, "file": edit["scope"]})
            else:
                parts[slot].append({**row, "active": True})
        else:
            row = active_target(slot, edit["target_id"])
            if slot == "focus" and row.get("file") != edit["scope"]:
                raise MetaError(f"{where}: focus scope does not match the target fragment's file")
            if op == "revise":
                row.update({"text": edit["text"],
                            "evidence_ids": list(edit["evidence_ids"]),
                            "suspect_class": list(edit["suspect_class"]),
                            "revised_in": next_version})
            elif slot == "focus":
                fragments.remove(row)
                row.update({"active": False, "retired_in": next_version,
                            "retire_evidence_ids": list(edit["evidence_ids"])})
                retired_focus.append(row)
            else:
                row.update({"active": False, "retired_in": next_version,
                            "retire_evidence_ids": list(edit["evidence_ids"])})
        history.append({"round": number, "version": next_version, "index": i,
                        "status": "applied", "created_id": created_id, **edit})

    for name in ("relations", "example", "pitfalls"):
        active = [row for row in parts[name] if row.get("active", True)]
        text = "\n\n".join(row.get("text", "").strip() for row in active
                            if row.get("text", "").strip())
        if len(text) > GLOBAL_SLOT_MAX:
            raise MetaError(f"{name}: active slot length {len(text)} exceeds {GLOBAL_SLOT_MAX}")
        new_slots[name].update({"id": f"{name}.{next_version}", "text": text,
                                "parts": parts[name]})
    for row in fragments:
        if len(str(row.get("text") or "")) > FOCUS_FRAGMENT_MAX:
            raise MetaError(f"focus fragment {row.get('id')} exceeds {FOCUS_FRAGMENT_MAX}")
    total_focus = sum(len(str(row.get("text") or "")) for row in fragments)
    if total_focus > FOCUS_TOTAL_MAX:
        raise MetaError(f"active focus length {total_focus} exceeds {FOCUS_TOTAL_MAX}")
    gap_focus = sum(bool(set(row.get("evidence_ids") or []) & gap_ids) for row in fragments)
    if gap_focus < FOCUS_GAP_MIN:
        raise MetaError(f"active S0-gap-backed focus fragments {gap_focus} < K={FOCUS_GAP_MIN}")

    new_slots["template_version"] = next_version
    new_focus.update({"template_version": next_version, "id": f"focus.{next_version}",
                      "fragments": fragments, "retired": retired_focus})
    with tempfile.TemporaryDirectory(dir=rd / "meta") as td:
        tmp = pathlib.Path(td)
        sp, fp = tmp / "slots.json", tmp / "focus.json"
        sp.write_text(_canonical(new_slots), encoding="utf-8")
        fp.write_text(_canonical(new_focus), encoding="utf-8")
        assembled = tmp / "template"
        manifest = triage_template.prepare(assembled, slots=sp, focus=fp)
        if ((assembled / "AGENTS.skeleton.md").read_bytes()
                != triage_template.DEFAULT_AGENTS.read_bytes()
                or (assembled / "triage.skeleton.md").read_bytes()
                != triage_template.DEFAULT_PROMPT.read_bytes()):
            raise MetaError("the assembled skeleton differs byte-for-byte from v0")
    return new_slots, new_focus, history, manifest, gap_focus


def _stamp(commands_dir, status, from_version, to_version, template_hash, edits, reasons):
    return provenance.stamp(
        commands_dir, "meta", "production", meta_status=status,
        meta_from_version=from_version, meta_to_version=to_version,
        next_template_hash=template_hash, edit_commands=edits,
        meta_reasons=reasons,
    )


def _finish(rd, slots, focus, prior_history, status, reasons, edits=(),
            new_slots=None, new_focus=None, applied_history=(), manifest=None,
            gap_focus=0, called=False):
    meta, next_dir = rd / "meta", rd / "meta/next"
    use_slots, use_focus = (new_slots, new_focus) if status == "applied" else (slots, focus)
    history = list(prior_history) + list(applied_history if status == "applied" else [])
    _atomic(next_dir / "slots.json", _canonical(use_slots))
    _atomic(next_dir / "focus.json", _canonical(use_focus))
    _atomic(meta / "history.jsonl", "".join(
        json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in history))
    from_version, to_version = slots["template_version"], use_slots["template_version"]
    template_hash = (manifest or {}).get("template_hash")
    if not template_hash:
        template_hash = _json(rd / "template/manifest.json").get("template_hash")
    check = {
        "pass": status == "applied", "status": status, "reasons": list(reasons),
        "from_version": from_version, "to_version": to_version,
        "template_hash": template_hash, "called": called,
        "edits": len(edits), "active_gap_focus_fragments": gap_focus,
        "limits": {"edit_text": EDIT_TEXT_MAX, "global_slot": GLOBAL_SLOT_MAX,
                   "focus_fragment": FOCUS_FRAGMENT_MAX, "focus_total": FOCUS_TOTAL_MAX,
                   "focus_gap_min": FOCUS_GAP_MIN},
    }
    _atomic(meta / "check.json", _canonical(check))
    _stamp(meta / "commands", status, from_version, to_version,
           template_hash, list(edits), list(reasons))
    result = {"round": _json(rd / "round.json")["round"], **check,
              "next_slots": "next/slots.json", "next_focus": "next/focus.json",
              "history": "history.jsonl"}
    _atomic(meta / "result.json", _canonical(result))
    if status == "applied":
        print(f"\n=== META TEMPLATE APPLIED: {from_version} -> {to_version} "
              f"({template_hash}) ===")
    else:
        print(f"\n!!! META TEMPLATE FALLBACK: keeping {from_version} !!!")
        for reason in reasons:
            print(f"  !! {reason}")
    return result


def _retryable(rd, phase, reason, called=False, returncode=None):
    meta = pathlib.Path(rd) / "meta"
    meta.mkdir(parents=True, exist_ok=True)
    row = {
        "at": datetime.datetime.now().astimezone().isoformat(),
        "phase": phase, "reason": str(reason), "called": called,
        "returncode": returncode, "result_written": False,
    }
    with (meta / "attempt_failures.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    (meta / "result.json").unlink(missing_ok=True)
    print(f"\n!!! META RETRYABLE FAILURE [{phase}] — NO result.json !!!")
    print(f"  !! {reason}")
    print("  !! fix the cause and run the same meta command again")
    raise RetryableMetaError(str(reason))


def run(round_dir):
    rd = pathlib.Path(round_dir).resolve()
    result_path = rd / "meta/result.json"
    if result_path.is_file():
        result = _json(result_path)
        for rel in (result.get("next_slots"), result.get("next_focus")):
            if not rel or not (rd / "meta" / rel).is_file():
                raise MetaError(f"completed meta result is missing its next template: {rel}")
        print(f"=== META ALREADY COMPLETE for {rd.name}: {result.get('status')} "
              f"{result.get('to_version')} (not calling again) ===")
        return result

    try:
        state = _json(rd / "round.json")
        if state.get("state") != "done" or int(state.get("round") or 0) < 1:
            raise MetaError("the meta pass takes one completed round N>=1")
        number = int(state["round"])
        slots = _json(rd / "template/slots.json")
        focus = _json(rd / "template/focus.json")
        prior_history = _previous_history(rd, number)
    except (KeyError, MetaError, OSError, ValueError) as e:
        _retryable(rd, "prompt", str(e))
    try:
        table_error = _ensure_tables(rd)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        _retryable(rd, "tables", str(e))
    if table_error:
        _retryable(rd, "tables", table_error)
    try:
        conclusions = _jsonl(rd / "meta/conclusions.jsonl")
        gaps = _jsonl(rd / "meta/s0_blanks.jsonl")
        prompt_rows = _jsonl(rd / "1_llm/triage_prompts/manifest.jsonl")
        prompt_files = {row["file"] for row in prompt_rows if row.get("file")}
        if not conclusions or not gaps or not prompt_files:
            raise MetaError("meta inputs or the S1 prompt-file list are empty")
        pdir, commands_dir = rd / "meta/prompts", rd / "meta/commands"
        _atomic(pdir / "meta.md", _prompt(conclusions, gaps, slots, focus, prior_history))
        provenance.stamp(
            pdir, "meta-prompts", "production", round=number,
            template_version=slots["template_version"],
            conclusions_hash=_hash(rd / "meta/conclusions.jsonl"),
            s0_blanks_hash=_hash(rd / "meta/s0_blanks.jsonl"),
        )
    except (KeyError, MetaError, OSError, ValueError) as e:
        _retryable(rd, "prompt", str(e))

    env = dict(os.environ)
    env.update({"LABEL": "production", "PAR": "1", "STAGE": "s1_meta"})
    try:
        rc = subprocess.run(
            ["bash", S1BIN / "run_codex.sh", "meta", pdir, commands_dir], env=env
        ).returncode
    except (OSError, subprocess.SubprocessError) as e:
        _retryable(rd, "codex", f"could not run meta Codex: {e}", called=True)
    if rc != 0 or not (commands_dir / "meta.json").is_file():
        missing = " and wrote no meta.json" if not (commands_dir / "meta.json").is_file() else ""
        _retryable(rd, "codex", f"meta Codex call failed with exit {rc}{missing}",
                   called=True, returncode=rc)
    raw = None
    try:
        raw = _json(commands_dir / "meta.json")
        edits = _commands(raw)
        new_slots, new_focus, applied, manifest, gap_focus = _apply(
            rd, number, slots, focus, edits, conclusions, gaps, prompt_files)
    except (KeyError, MetaError, OSError, ValueError) as e:
        edits = raw.get("edits", []) if isinstance(raw, dict) else []
        edits = edits if isinstance(edits, list) else []
        return _finish(rd, slots, focus, prior_history, "fallback", [str(e)],
                       edits=edits, called=True)
    return _finish(rd, slots, focus, prior_history, "applied", [], edits=edits,
                   new_slots=new_slots, new_focus=new_focus,
                   applied_history=applied, manifest=manifest,
                   gap_focus=gap_focus, called=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("round_dir", help="a completed runs/round-N directory")
    args = ap.parse_args(argv)
    try:
        run(args.round_dir)
    except RetryableMetaError:
        return 2
    except (MetaError, OSError, ValueError) as e:
        print(f"!! meta pass could not preserve or build a template: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
