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
import shutil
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
PROMPT_CHAR_MAX = 524288
VERSION_RE = re.compile(r"^v([0-9]+)$")
LOCKED_SKELETON_BASELINE = "sha256:af242366addc8e01"
_STAGE2_LOCKED_EXTENSION = (
    "Downstream candidate cards now measure each request-controlled path gate. Include the entry,\n"
    "validation, state, and rejection functions needed to identify those gates in the bundle;\n"
    "otherwise the hunter cannot cite the condition and rejection lines that must be passed on\n"
    "the way to the trigger. This does not narrow the sweep or require proving the hypothesis.\n\n"
)


class MetaError(RuntimeError):
    pass


class FinalApplyError(MetaError):
    def __init__(self, reason, history, rejected_edits, applied_edits):
        super().__init__(reason)
        self.history = history
        self.rejected_edits = rejected_edits
        self.applied_edits = applied_edits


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


def _baseline_projection_hash():
    agents = triage_template.DEFAULT_AGENTS.read_text(encoding="utf-8")
    if agents.count(_STAGE2_LOCKED_EXTENSION) != 1:
        raise MetaError("the approved stage-2 path-gate skeleton extension is missing or duplicated")
    projected = agents.replace(_STAGE2_LOCKED_EXTENSION, "")
    prompt = triage_template.DEFAULT_PROMPT.read_text(encoding="utf-8")
    return triage_template._hash([
        ("AGENTS.skeleton.md", projected), ("triage.skeleton.md", prompt)])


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


def _parts_view(slots):
    out = copy.deepcopy(slots)
    for name in ("relations", "example", "pitfalls"):
        row = out[name]
        row.setdefault("parts", [{"id": row["id"], "text": row["text"],
                                  "active": True, "evidence_ids": [],
                                  "suspect_class": []}])
    return out


def _outcome_summary(conclusions):
    hypotheses = collections.Counter(row.get("conclusion") for row in conclusions)
    candidates, nonconfirming = collections.Counter(), collections.Counter()
    confirmed_nonconfirming = []
    total = 0
    for row in conclusions:
        lead = len(row.get("candidate_ids") or [])
        if lead:
            candidates[row.get("conclusion")] += lead
            total += lead
        for item in row.get("nonconfirming_candidates") or []:
            conclusion = item.get("conclusion")
            candidates[conclusion] += 1
            nonconfirming[conclusion] += 1
            total += 1
            if conclusion == "target" and item.get("cand_id"):
                confirmed_nonconfirming.append(item["cand_id"])
    return {
        "hypothesis_rows": {str(k): v for k, v in sorted(hypotheses.items())},
        "candidate_outcomes": {
            "total": total,
            "by_conclusion": {str(k): v for k, v in sorted(candidates.items())},
            "nonconfirming_by_conclusion": {
                str(k): v for k, v in sorted(nonconfirming.items())},
            "target_nonconfirming_ids": sorted(confirmed_nonconfirming),
        },
    }


def _hypothesis_index(conclusions):
    keys = ("hypothesis_id", "bundle_id", "source_file", "suspect_class",
            "conclusion", "furthest_stage")
    return [{key: row.get(key) for key in keys} for row in conclusions]


def _prompt(rd, conclusions, slots, focus, history):
    rd = pathlib.Path(rd)
    prompt_rows = _jsonl(rd / "1_llm/triage_prompts/manifest.jsonl")
    focus_scope_files = sorted({row.get("file") for row in prompt_rows if row.get("file")})
    if not focus_scope_files:
        raise MetaError("the S1 prompt-file allowlist is empty")
    paths = {
        "conclusions": str(rd / "meta/conclusions.jsonl"),
        "s0_blanks": str(rd / "meta/s0_blanks.jsonl"),
        "focus_status": str(rd / "meta/focus_status.jsonl"),
        "lens_results": str(rd / "1_llm/hunt/<agent>/<bundle_id>.json"),
        "candidate_pool": str(rd / "1_llm/pool/candidates.jsonl"),
        "s3_give_up": str(rd / "3_test/gate/given_up.jsonl"),
        "s4_results": str(rd / "4_fuzz/fuzz/<cand_id>.<kernel>.json"),
        "diagnosis": str(rd / "diag/<cand_id>.json"),
    }
    guide = {
        "read_scope": str(rd),
        "required": {
            paths["conclusions"]: (
                "one row per hypothesis: stable hypothesis_id, bundle and source, conclusion, "
                "full lens reasons/evidence, candidate IDs, nonconfirming candidate outcomes, template provenance"),
            paths["s0_blanks"]: (
                "one still-uncovered function x defect class across this round series: stable "
                "gap_id, file, function, line, suspect_class, s0_position"),
            paths["focus_status"]: (
                "one active focus fragment: each gap evidence ID, whether it is still blank, "
                "and the first round that filled it"),
        },
        "optional_detail": {
            paths["lens_results"]: "raw per-lens findings and refutations",
            paths["candidate_pool"]: "candidate state and rank",
            paths["s3_give_up"]: "S3 terminal give-up records",
            paths["s4_results"]: "candidate x kernel verdict and reports",
            paths["diagnosis"]: "not-reproduced diagnostic branch",
        },
    }
    sections = {
        "instructions": "\n".join([
            "# Improve the next triage template", "",
            "Return edit commands only. The rules and output schema are in AGENTS.md.",
            f"Read only inside `{rd}`. Open both complete required tables listed below before",
            "editing; the index and counts are navigation aids, not evidence substitutes.",
            "Rows with `pipeline_cause: true` are pipeline causes, not template failures; do not",
            "use them alone to justify an edit. The machine validates every evidence ID against",
            "the complete files. At least 3 S0-gap-backed focus fragments must be active after",
            "the edits.", "",
        ]),
        "outcome_summary": "\n".join([
            "## Outcome counts", "", "```json",
            json.dumps(_outcome_summary(conclusions), ensure_ascii=False, indent=2),
            "```", "",
        ]),
        "hypothesis_index": "\n".join([
            "## Hypothesis index (open conclusions.jsonl for reasons and evidence)", "",
            "```jsonl", "\n".join(json.dumps(row, ensure_ascii=False)
                                      for row in _hypothesis_index(conclusions)),
            "```", "",
        ]),
        "file_guide": "\n".join([
            "## Read-only round files and fields", "", "```json",
            json.dumps(guide, ensure_ascii=False, indent=2), "```", "",
        ]),
        "focus_scope_allowlist": "\n".join([
            "## Allowed source paths for focus scope", "",
            "A focus edit's scope must be exactly one value from this list:", "",
            "```json", json.dumps(focus_scope_files, ensure_ascii=False, indent=2),
            "```", "",
        ]),
        "template": "\n".join([
            "## Template used by this round (slots and focus fragments)", "", "```json",
            json.dumps({"slots": _parts_view(slots), "focus": focus},
                       ensure_ascii=False, indent=2), "```", "",
        ]),
        "history": "\n".join([
            "## Prior edit history", "", "```jsonl",
            "\n".join(json.dumps(row, ensure_ascii=False) for row in history) or "(none)",
            "```", "",
        ]),
    }
    prompt = "\n".join(sections.values())
    sizes = {name: len(text) for name, text in sections.items()}
    sizes["separators"] = len(prompt) - sum(sizes.values())
    return prompt, sizes


def _commands(data):
    if set(data) != {"edits"} or not isinstance(data.get("edits"), list):
        raise MetaError("the response must be exactly one object with an edits array")
    valid, rejected = [], []
    for i, edit in enumerate(data["edits"], 1):
        where = f"edits[{i}]"
        try:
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
                raise MetaError(
                    f"{where}: text exceeds {EDIT_TEXT_MAX} characters or is not a string")
            if (not isinstance(edit["evidence_ids"], list) or not edit["evidence_ids"]
                    or not all(isinstance(x, str) and x for x in edit["evidence_ids"])):
                raise MetaError(f"{where}: evidence_ids must be a nonempty string array")
            classes = edit["suspect_class"]
            if (not isinstance(classes, list) or not classes
                    or len(set(classes)) != len(classes) or not set(classes) <= CLASSES):
                raise MetaError(
                    f"{where}: suspect_class must use only {sorted(CLASSES)}")
            if edit["op"] == "add" and edit["target_id"] is not None:
                raise MetaError(f"{where}: add requires target_id=null")
            if edit["op"] in ("revise", "retire") and not edit["target_id"]:
                raise MetaError(f"{where}: {edit['op']} requires target_id")
            if edit["op"] == "retire" and edit["text"]:
                raise MetaError(f"{where}: retire requires empty text")
            if edit["op"] != "retire" and not edit["text"].strip():
                raise MetaError(f"{where}: add/revise text is empty")
        except MetaError as exc:
            rejected.append({"index": i, "reason": str(exc), "edit": edit})
        else:
            valid.append((i, edit))
    return valid, rejected


def _active_parts(slots, name):
    row = slots[name]
    parts = row.get("parts")
    if parts is None:
        parts = [{"id": row["id"], "text": row["text"], "active": True,
                  "evidence_ids": [], "suspect_class": [], "created_in": "v0"}]
    if not isinstance(parts, list):
        raise MetaError(f"slots.json {name}.parts is not an array")
    return copy.deepcopy(parts)


def _apply(rd, number, slots, focus, edits, conclusions, gaps, prompt_files,
           rejected_edits=None):
    baseline = _baseline_projection_hash()
    if baseline != LOCKED_SKELETON_BASELINE:
        raise MetaError(f"locked skeleton baseline changed: {baseline} != "
                        f"{LOCKED_SKELETON_BASELINE}")
    current = _version(slots)
    if _version(focus) != current:
        raise MetaError("slots.json and focus.json versions differ")
    next_version = f"v{current + 1}"
    conclusion_ids = {row.get("hypothesis_id") for row in conclusions}
    gap_ids = {row.get("gap_id") for row in gaps}
    gaps_by_id = {row.get("gap_id"): row for row in gaps}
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

    rejected = list(rejected_edits or [])
    applied_edits = []
    for item in rejected:
        raw = item.get("edit")
        row = {"round": number, "version": next_version, "index": item["index"],
               "status": "rejected", "reason": item["reason"]}
        if isinstance(raw, dict):
            row.update(raw)
        else:
            row["command"] = raw
        history.append(row)

    for i, edit in edits:
        where = f"edits[{i}]"
        try:
            unknown = sorted(set(edit["evidence_ids"]) - evidence_ids)
            if unknown:
                raise MetaError(
                    f"{where}: evidence IDs do not exist in this round: {unknown}")
            slot, op = edit["slot"], edit["op"]
            if slot == "focus":
                if edit["scope"] not in prompt_files:
                    raise MetaError(
                        f"{where}: focus file was not in this round's S1 prompts: "
                        f"{edit['scope']!r}")
                if op in ("add", "revise"):
                    for eid in edit["evidence_ids"]:
                        gap = gaps_by_id.get(eid)
                        if gap and gap.get("suspect_class") not in edit["suspect_class"]:
                            raise MetaError(
                                f"{where}: gap {eid} suspect_class "
                                f"{gap.get('suspect_class')!r} is not in the focus edit "
                                f"classes {edit['suspect_class']}")
                        if gap and gap.get("file") != edit["scope"]:
                            raise MetaError(
                                f"{where}: gap {eid} file {gap.get('file')!r} differs from "
                                f"the focus scope {edit['scope']!r}")
            elif edit["scope"] != "global":
                raise MetaError(f"{where}: {slot} scope must be 'global'")
            if slot == "pitfalls":
                cited = set(edit["evidence_ids"]) & set(refuted)
                same_kind = max((sum(cls in refuted[eid] for eid in cited)
                                 for cls in edit["suspect_class"]), default=0)
                if same_kind < 3:
                    raise MetaError(
                        f"{where}: pitfalls needs 3 same-kind distinct lens_refuted IDs, "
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
                    raise MetaError(
                        f"{where}: focus scope does not match the target fragment's file")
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
        except MetaError as exc:
            reason = str(exc)
            rejected.append({"index": i, "reason": reason, "edit": edit})
            history.append({"round": number, "version": next_version, "index": i,
                            "status": "rejected", "reason": reason, **edit})
            continue
        applied_edits.append(edit)
        history.append({"round": number, "version": next_version, "index": i,
                        "status": "applied", "created_id": created_id, **edit})

    history.sort(key=lambda row: row["index"])
    rejected.sort(key=lambda row: row["index"])

    for name in ("relations", "example", "pitfalls"):
        active = [row for row in parts[name] if row.get("active", True)]
        text = "\n\n".join(row.get("text", "").strip() for row in active
                            if row.get("text", "").strip())
        if len(text) > GLOBAL_SLOT_MAX:
            raise FinalApplyError(f"{name}: active slot length {len(text)} exceeds {GLOBAL_SLOT_MAX}", history, rejected, applied_edits)
        new_slots[name].update({"id": f"{name}.{next_version}", "text": text,
                                "parts": parts[name]})
    for row in fragments:
        if len(str(row.get("text") or "")) > FOCUS_FRAGMENT_MAX:
            raise FinalApplyError(f"focus fragment {row.get('id')} exceeds {FOCUS_FRAGMENT_MAX}", history, rejected, applied_edits)
    total_focus = sum(len(str(row.get("text") or "")) for row in fragments)
    if total_focus > FOCUS_TOTAL_MAX:
        raise FinalApplyError(f"active focus length {total_focus} exceeds {FOCUS_TOTAL_MAX}", history, rejected, applied_edits)
    gap_focus = sum(any(
        (gap := gaps_by_id.get(eid))
        and gap.get("file") == row.get("file")
        and gap.get("suspect_class") in (row.get("suspect_class") or [])
        for eid in row.get("evidence_ids") or []) for row in fragments)
    if gap_focus < FOCUS_GAP_MIN:
        raise FinalApplyError(f"active S0-gap-backed focus fragments {gap_focus} < K={FOCUS_GAP_MIN}", history, rejected, applied_edits)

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
            raise MetaError(
                "the assembled skeleton differs from the locked repository skeleton "
                f"(baseline {LOCKED_SKELETON_BASELINE}; approved stage-2 contract bytes included)")
    return (new_slots, new_focus, history, manifest, gap_focus,
            applied_edits, rejected)


def _stamp(commands_dir, status, from_version, to_version, template_hash, edits, reasons):
    return provenance.stamp(
        commands_dir, "meta", "production", meta_status=status,
        meta_from_version=from_version, meta_to_version=to_version,
        next_template_hash=template_hash, edit_commands=edits,
        meta_reasons=reasons,
    )


def _finish(rd, slots, focus, prior_history, status, reasons, edits=(),
            new_slots=None, new_focus=None, applied_history=(), manifest=None,
            gap_focus=0, called=False, rejected_edits=()):
    meta, next_dir = rd / "meta", rd / "meta/next"
    use_slots, use_focus = (new_slots, new_focus) if status == "applied" else (slots, focus)
    history = list(prior_history) + list(applied_history if status == "applied" else [])
    _atomic(next_dir / "slots.json", _canonical(use_slots))
    _atomic(next_dir / "focus.json", _canonical(use_focus))
    _atomic(meta / "history.jsonl", "".join(
        json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in history))
    from_version, to_version = slots["template_version"], use_slots["template_version"]
    template_hash = (manifest or {}).get("template_hash")
    skeleton_hash = (manifest or {}).get("skeleton_hash")
    if not template_hash:
        current_manifest = _json(rd / "template/manifest.json")
        template_hash = current_manifest.get("template_hash")
        skeleton_hash = current_manifest.get("skeleton_hash")
    check = {
        "pass": status == "applied", "status": status, "reasons": list(reasons),
        "from_version": from_version, "to_version": to_version,
        "template_hash": template_hash, "called": called,
        "skeleton_hash": skeleton_hash,
        "turn_started": called,
        "locked_skeleton_baseline": LOCKED_SKELETON_BASELINE,
        "edits": len(edits), "rejected_edits": [
            {"index": row["index"], "reason": row["reason"]}
            for row in rejected_edits],
        "active_gap_focus_fragments": gap_focus,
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


def _validation_failed(rd, slots, prior_history, reason, edits=(),
                       rejected_edits=(), edit_history=()):
    meta, next_dir = pathlib.Path(rd) / "meta", pathlib.Path(rd) / "meta/next"
    for name in ("slots.json", "focus.json"):
        (next_dir / name).unlink(missing_ok=True)
    edit_history = [
        {**row, "status": "not_applied"} if row.get("status") == "applied" else row
        for row in edit_history
    ]
    _atomic(meta / "history.jsonl", "".join(
        json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
        for row in list(prior_history) + edit_history))
    version = slots["template_version"]
    manifest = _json(pathlib.Path(rd) / "template/manifest.json")
    check = {
        "pass": False, "status": "validation_failed", "reasons": [str(reason)],
        "from_version": version, "to_version": None,
        "template_hash": manifest.get("template_hash"),
        "skeleton_hash": manifest.get("skeleton_hash"),
        "locked_skeleton_baseline": LOCKED_SKELETON_BASELINE,
        "called": True, "turn_started": True, "edits": len(edits),
        "rejected_edits": [{"index": row["index"], "reason": row["reason"]}
                           for row in rejected_edits],
    }
    _atomic(meta / "check.json", _canonical(check))
    _stamp(meta / "commands", "validation_failed", version, None,
           manifest.get("template_hash"), list(edits), [str(reason)])
    result = {"round": _json(pathlib.Path(rd) / "round.json")["round"], **check,
              "history": "history.jsonl"}
    _atomic(meta / "result.json", _canonical(result))
    print(f"\n!!! META VALIDATION FAILED: round remains at {version}; "
          "the next round is blocked !!!")
    print(f"  !! {reason}")
    return result


def _retryable(rd, phase, reason, called=False, turn_started=None, returncode=None):
    meta = pathlib.Path(rd) / "meta"
    meta.mkdir(parents=True, exist_ok=True)
    if turn_started is False:
        called = False
    row = {
        "at": datetime.datetime.now().astimezone().isoformat(),
        "phase": phase, "reason": str(reason), "called": called,
        "turn_started": turn_started,
        "returncode": returncode, "result_written": False,
    }
    with (meta / "attempt_failures.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    (meta / "result.json").unlink(missing_ok=True)
    print(f"\n!!! META RETRYABLE FAILURE [{phase}] -- NO result.json !!!")
    print(f"  !! {reason}")
    print("  !! fix the cause and run the same meta command again")
    raise RetryableMetaError(str(reason))


def _line_count(path):
    path = pathlib.Path(path)
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines()
               if line.strip()) if path.is_file() else 0


def _failed_turn_started(commands_dir, failures_before, calls_before):
    failures = _jsonl(pathlib.Path(commands_dir) / "failures.jsonl", required=False)
    new_failures = failures[failures_before:]
    new_calls = _line_count(pathlib.Path(commands_dir) / ".calls") - calls_before
    if new_calls <= 0:
        return False
    return not new_failures or any(row.get("turn_started") is not False
                                   for row in new_failures)


def _discard_failed_call_stamps(pdir, commands_dir):
    if (pathlib.Path(commands_dir) / "meta.json").is_file():
        return
    for path in (pathlib.Path(pdir) / "run.json",
                 pathlib.Path(commands_dir) / "run.json"):
        path.unlink(missing_ok=True)


def run(round_dir):
    rd = pathlib.Path(round_dir).resolve()
    result_path = rd / "meta/result.json"
    if result_path.is_file():
        result = _json(result_path)
        if result.get("status") != "applied":
            print(f"=== META ALREADY STOPPED for {rd.name}: {result.get('status')} "
                  "(not calling again) ===")
            return result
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
        _retryable(rd, "prompt", str(e), turn_started=False)
    try:
        table_error = _ensure_tables(rd)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        _retryable(rd, "tables", str(e), turn_started=False)
    if table_error:
        _retryable(rd, "tables", table_error, turn_started=False)
    try:
        conclusions = _jsonl(rd / "meta/conclusions.jsonl")
        gaps = _jsonl(rd / "meta/s0_blanks.jsonl")
        prompt_rows = _jsonl(rd / "1_llm/triage_prompts/manifest.jsonl")
        prompt_files = {row["file"] for row in prompt_rows if row.get("file")}
        prompt_file_by_name = {row["prompt"]: row["file"] for row in prompt_rows
                               if row.get("prompt") and row.get("file")}
        if not conclusions or not gaps or not prompt_files:
            raise MetaError("meta inputs or the S1 prompt-file list are empty")
        pdir, commands_dir = rd / "meta/prompts", rd / "meta/commands"
        prompt, sections = _prompt(rd, conclusions, slots, focus, prior_history)
        _atomic(pdir / "meta.md", prompt)
        size_report = {"limit_chars": PROMPT_CHAR_MAX, "total_chars": len(prompt),
                       "sections": sections}
        _atomic(rd / "meta/prompt_sizes.json", _canonical(size_report))
        if len(prompt) > PROMPT_CHAR_MAX:
            detail = ", ".join(f"{name}={size}" for name, size in sections.items())
            _retryable(rd, "prompt",
                       f"meta prompt {len(prompt)} chars exceeds {PROMPT_CHAR_MAX}; {detail}",
                       turn_started=False)
        _discard_failed_call_stamps(pdir, commands_dir)
        provenance.stamp(
            pdir, "meta-prompts", "production", round=number,
            template_version=slots["template_version"],
            conclusions_hash=_hash(rd / "meta/conclusions.jsonl"),
            s0_blanks_hash=_hash(rd / "meta/s0_blanks.jsonl"),
        )
    except RetryableMetaError:
        raise
    except (KeyError, MetaError, OSError, ValueError) as e:
        _retryable(rd, "prompt", str(e), turn_started=False)

    env = dict(os.environ)
    if shutil.which("codex", path=env.get("PATH")) is None:
        env["PATH"] = (env.get("PATH", "") + os.pathsep
                       + str(pathlib.Path.home() / ".local/bin"))
    env.update({"LABEL": "production", "PAR": "1", "STAGE": "s1_meta",
                "META_ROUND_DIR": str(rd),
                "LLM_GATE_ROOT": str(rd / "meta/gate")})
    failures_before = len(_jsonl(commands_dir / "failures.jsonl", required=False))
    calls_before = _line_count(commands_dir / ".calls")
    try:
        rc = subprocess.run(
            ["bash", S1BIN / "run_codex.sh", "meta", pdir, commands_dir], env=env
        ).returncode
    except (OSError, subprocess.SubprocessError) as e:
        _retryable(rd, "codex", f"could not run meta Codex: {e}",
                   turn_started=False)
    if rc != 0 or not (commands_dir / "meta.json").is_file():
        missing = " and wrote no meta.json" if not (commands_dir / "meta.json").is_file() else ""
        turn_started = _failed_turn_started(commands_dir, failures_before, calls_before)
        _retryable(rd, "codex", f"meta Codex call failed with exit {rc}{missing}",
                   called=turn_started, turn_started=turn_started, returncode=rc)
    raw = None
    try:
        raw = _json(commands_dir / "meta.json")
        edits, rejected = _commands(raw)
        for _index, edit in edits:
            if edit["slot"] == "focus":
                edit["scope"] = prompt_file_by_name.get(edit["scope"], edit["scope"])
        (new_slots, new_focus, applied, manifest, gap_focus,
         applied_edits, rejected) = _apply(
            rd, number, slots, focus, edits, conclusions, gaps, prompt_files,
            rejected_edits=rejected)
    except FinalApplyError as e:
        return _validation_failed(
            rd, slots, prior_history, str(e), edits=e.applied_edits,
            rejected_edits=e.rejected_edits, edit_history=e.history)
    except (KeyError, MetaError, OSError, ValueError) as e:
        raw_edits = raw.get("edits", []) if isinstance(raw, dict) else []
        raw_edits = raw_edits if isinstance(raw_edits, list) else []
        return _validation_failed(rd, slots, prior_history, str(e), edits=raw_edits)
    return _finish(rd, slots, focus, prior_history, "applied", [], edits=applied_edits,
                   new_slots=new_slots, new_focus=new_focus,
                   applied_history=applied, manifest=manifest,
                   gap_focus=gap_focus, called=True, rejected_edits=rejected)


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
