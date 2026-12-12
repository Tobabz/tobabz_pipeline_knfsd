#!/usr/bin/env python3
"""Build deterministic per-hypothesis conclusions and S0 coverage gaps for a closed round."""
import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
S1BIN = ROOT / "1_LLM_With_Static_Analyzer/bin"
PREP = ROOT / "0_Pipeline_Preparation"
sys.path.insert(0, str(S1BIN))
import pool

_S4_SPEC = importlib.util.spec_from_file_location(
    "_round_meta_s4_oracle", ROOT / "4_Targeted_Fuzzing/bin/oracle.py")
S4_ORACLE = importlib.util.module_from_spec(_S4_SPEC)
_S4_SPEC.loader.exec_module(S4_ORACLE)


CLASSES = ("memory", "lifetime", "concurrency")
AGENTS = CLASSES
MACHINE_KINDS = frozenset(("cite", "map", "oracle", "scope", "inscope", "card"))
PIPELINE_BRANCHES = frozenset(("oracle", "time", "budget", "d", "not_run",
                               "harness_language_missing",
                               "harness_language_inexpressible", "lab", "judge_invalid"))


class TableError(RuntimeError):
    pass


def _need(path):
    path = pathlib.Path(path)
    if not path.is_file():
        raise TableError(f"required input is missing: {path}")
    return path


def _json(path):
    path = _need(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise TableError(f"cannot read JSON {path}: {e}") from e
    if not isinstance(data, dict):
        raise TableError(f"expected a JSON object: {path}")
    return data


def _jsonl(path, required=True):
    path = pathlib.Path(path)
    if not path.is_file():
        if required:
            raise TableError(f"required input is missing: {path}")
        return []
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError as e:
            raise TableError(f"cannot read JSON {path}:{n}: {e}") from e
        if not isinstance(row, dict):
            raise TableError(f"expected a JSON object at {path}:{n}")
        rows.append(row)
    return rows


def _fields(row, names, where):
    missing = [name for name in names if name not in row]
    if missing:
        raise TableError(f"{where}: required fields are missing: {', '.join(missing)}")


def _stable_id(prefix, payload):
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":")).encode()
    return f"{prefix}-" + hashlib.sha256(raw).hexdigest()[:16]


def _atomic(path, text):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _dump_rows(rows):
    return "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows)


def _file_hash(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:16]


def _prompt_for(bundle, prompt_manifest):
    prompt = bundle.get("src_prompt")
    if prompt:
        rows = [r for r in prompt_manifest if r.get("prompt") == prompt]
    else:
        rows = [r for r in prompt_manifest if r.get("file") == bundle.get("src_file")]
        if len(rows) == 1:
            prompt = rows[0].get("prompt")
    if len(rows) != 1 or not prompt:
        raise TableError(
            f"{bundle.get('bundle_id')}: cannot identify exactly one creating prompt "
            f"(src_prompt={bundle.get('src_prompt')!r}, matches={len(rows)})")
    if rows[0].get("file") != bundle.get("src_file"):
        raise TableError(f"{bundle.get('bundle_id')}: src_prompt and src_file disagree")
    return prompt


def _template_for(prompt, triage_run):
    use = (triage_run.get("template_usage") or {}).get(prompt)
    if not isinstance(use, dict):
        raise TableError(f"triage/run.json has no template_usage for {prompt}")
    _fields(use, ("template_version", "template_hash", "agents_hash",
                  "slot_ids", "fragment_ids"), f"template_usage[{prompt!r}]")
    if not use["agents_hash"]:
        raise TableError(f"template_usage[{prompt!r}].agents_hash is empty")
    if not isinstance(use["slot_ids"], dict) or any(
            not use["slot_ids"].get(k) for k in ("relations", "example", "pitfalls", "focus")):
        raise TableError(f"template_usage[{prompt!r}].slot_ids is incomplete")
    if not isinstance(use["fragment_ids"], list):
        raise TableError(f"template_usage[{prompt!r}].fragment_ids is not a list")
    return {
        "prompt": prompt,
        "version": use["template_version"],
        "template_hash": use["template_hash"],
        "agents_hash": use["agents_hash"],
        "slot_ids": use["slot_ids"],
        "fragment_ids": use["fragment_ids"],
    }


def _hunt_rows(rd, bid, agents=AGENTS):
    out = {}
    for agent in agents:
        p = rd / "1_llm/hunt" / agent / f"{bid}.json"
        row = _json(p)
        _fields(row, ("bundle_id", "agent", "result", "findings", "refuted"), p)
        if row["agent"] != agent:
            raise TableError(f"{p}: agent is {row['agent']!r}, expected {agent!r}")
        if not isinstance(row["findings"], list) or not isinstance(row["refuted"], list):
            raise TableError(f"{p}: findings/refuted must be arrays")
        out[agent] = row
    return out


def _old_bundle(rd, agent, bid):
    for row in _jsonl(rd / "1_llm/hunt" / agent / "reuse.jsonl", required=False):
        if row.get("out") == f"{bid}.json":
            return row.get("bundle_old") or bid
    return bid


def _is_rederived_candidate(rd, cid):
    p = rd / "1_llm/pool/inbox" / f"{cid}.json"
    if not p.is_file():
        return False
    record = _json(p)
    run_dir = str((record.get("run") or {}).get("dir") or "").replace("\\", "/")
    return "/1_llm/rederive/" in f"/{run_dir.strip('/')}/"


def _candidate_for_finding(rd, counter, bid, agent, index):
    old_bid = _old_bundle(rd, agent, bid)
    all_hits = set()
    for key, cid in (counter.get("by_src") or {}).items():
        parts = str(key).split("|")
        for j in range(max(0, len(parts) - 2)):
            if parts[j:j + 3] == [old_bid, agent, str(index)]:
                all_hits.add(cid)
    hits = {cid for cid in all_hits if not _is_rederived_candidate(rd, cid)}
    if len(hits) != 1:
        raise TableError(
            f"{bid}/{agent}/findings[{index}]: expected one original pool candidate, "
            f"got {sorted(hits)} (all matches: {sorted(all_hits)})")
    return next(iter(hits))


def _latest(rows, cid, kind=None):
    got = [r for r in rows if r.get("cand_id") == cid
           and (kind is None or r.get("kind") == kind)]
    return sorted(got, key=lambda r: str(r.get("at") or ""))[-1] if got else None


def _machine_reason(rd, cid, candidate, verdicts, unverifiable):
    reasons = []
    latest = {}
    for v in sorted((v for v in verdicts if v.get("cand_id") == cid),
                    key=lambda r: str(r.get("at") or "")):
        latest[v.get("kind")] = v
    for kind in sorted(MACHINE_KINDS):
        v = latest.get(kind)
        if v and v.get("result") == "fail":
            reasons.append({"stage": "s1_machine", "source": "1_llm/pool/verdicts.jsonl",
                            "kind": kind, "reason": v.get("evidence")})
    uv = next((r for r in unverifiable if r.get("cand_id") == cid), None)
    if uv:
        uv_kind = (uv.get("_unverifiable") or {}).get("why")
        uv_stage = "s2" if uv_kind == "location_out_of_s2_scope" else "s1_machine"
        reasons.append({"stage": uv_stage,
                        "source": "1_llm/pool/unverifiable.jsonl",
                        "kind": uv_kind,
                        "reason": (uv.get("_unverifiable") or {}).get("why_text")})
    for row in _jsonl(rd / "1_llm/merge/known_duplicates.jsonl", required=False):
        if row.get("accepted") and cid in (row.get("members") or []):
            known = row.get("known") or {}
            reasons.append({
                "stage": "s1_machine",
                "source": "1_llm/merge/known_duplicates.jsonl",
                "kind": "already_reported_duplicate",
                "reason": (f"same root defect as {known.get('round', 'prior round')} "
                           f"candidate {known.get('known_report', row.get('known_report'))}: "
                           f"{known.get('report_head', '')}"),
            })
    p = rd / "2_gen/out/build" / f"{cid}.json"
    if p.is_file():
        d = _json(p)
        _fields(d, ("cand_id", "stage", "why"), p)
        reasons.append({"stage": "s2", "source": "2_gen/out/build",
                        "kind": d.get("category") or d["stage"],
                        "reason": d["why"]})
    for rel, key in (("2_gen/parked/parked.jsonl", "why"),
                     ("2_gen/parked/not_run.jsonl", "kind"),
                     ("2_gen/out/gen_prompts/skipped.jsonl", "kinds"),
                     ("2_gen/out/llm_failed.jsonl", "why")):
        for d in _jsonl(rd / rel, required=False):
            if d.get("cand_id") == cid:
                kinds = d.get(key)
                kinds = kinds if isinstance(kinds, list) else [kinds]
                for kind in kinds:
                    reasons.append({"stage": "s2", "source": rel,
                                    "kind": kind,
                                    "reason": d.get("detail", kind)})
    p = rd / "off_profile" / f"{cid}.json"
    if p.is_file():
        d = _json(p)
        reasons.append({"stage": "s2", "source": "off_profile", "kind": d.get("kind"),
                        "reason": d.get("why")})
    state = str(candidate.get("state") or "")
    if not reasons and (state == "rejected" or state.startswith("out of scope")
                        or state.startswith("relocate")):
        reasons.append({"stage": "s1_machine", "source": "1_llm/pool/candidates.jsonl",
                        "kind": state, "reason": state})
    return reasons


def _diag_branch(category):
    if category in ("axis", "c"):
        return "time"
    return category


def _candidate_outcome(rd, cid, candidate, verdicts, unverifiable, given_up,
                       background_heads):
    reach_path = rd / f"3_test/reach/{cid}.json"
    reach = _json(reach_path) if reach_path.is_file() else {}
    s3_state = ({"gate": reach.get("gate"),
                 "strong_signal": bool(reach.get("strong_signal")),
                 "first_failed_gate": reach.get("first_failed_gate")}
                if reach else None)
    fuzz = []
    fdir = rd / "4_fuzz/fuzz"
    if fdir.is_dir():
        for p in sorted(fdir.glob(f"{cid}.*.json")):
            if p.name.count(".") != 2:
                continue
            row = _json(p)
            _fields(row, ("cand_id", "kernel", "verdict", "verdict_why"), p)
            if row["cand_id"] != cid:
                raise TableError(f"{p}: cand_id is {row['cand_id']!r}, expected {cid!r}")
            fuzz.append((p, row))
    attributed = [(r, S4_ORACLE.result_attribution(r, background_heads))
                  for _p, r in fuzz]
    reports = [r for r, kind in attributed if kind == "target"]
    if reports:
        return 6, "target", "s4", {
            "reason": f"{len(reports)} S4 candidate x kernel result(s) contain target-attributed reports",
            "reports": [{"kernel": r["kernel"], "attribution": "target"} for r in reports],
            "pipeline_cause": False, "s3": s3_state,
        }
    in_scope = [r for r, kind in attributed if kind == "in_scope"]
    if in_scope:
        return 5, "in_scope", "s4", {
            "reason": f"{len(in_scope)} S4 result(s) contain in-scope reports not attributed to the candidate target",
            "reports": [{"kernel": r["kernel"], "attribution": "in_scope"} for r in in_scope],
            "pipeline_cause": False, "s3": s3_state,
        }
    indeterminate = [r for r, kind in attributed if kind == "indeterminate"]
    if indeterminate:
        return 4, "indeterminate", "s4", {
            "reason": f"{len(indeterminate)} S4 result(s) retained evidence that could not support a target verdict",
            "reports": [{"kernel": r["kernel"], "attribution": "indeterminate"}
                        for r in indeterminate],
            "pipeline_cause": any(r.get("run_state") in ("lab unstable", "oracle did not fire")
                                  for r in indeterminate),
            "s3": s3_state,
        }
    no_report_verdicts = {"not_reproduced", "exhausted", "blocked", "error", "unjudged",
                          "not_run"}
    unexpected = sorted({str(r.get("verdict")) for _p, r in fuzz
                         if r.get("verdict") not in no_report_verdicts | {"reported"}})
    if unexpected:
        raise TableError(f"{cid}: S4 terminal verdict has no conclusion-table category: {unexpected}")
    not_run = [r for r, kind in attributed if kind == "not_run"]
    nonbackground = [r for r, kind in attributed if kind == "not_reproduced"]
    if not_run and not nonbackground:
        return 4, "not_run", "s4", {
            "reason": "; ".join(str(r.get("verdict_why") or "S4 did not run")
                                for r in not_run),
            "diagnostic_category": "not_run", "diagnostic_branch": "not_run",
            "pipeline_cause": True,
            "verdicts": [{"kernel": r["kernel"], "verdict": r["verdict"]}
                         for r in not_run],
            "s3": s3_state,
        }
    if nonbackground:
        p = rd / "diag" / f"{cid}.json"
        diag = _json(p)
        _fields(diag, ("cand_id", "category", "why", "entered_from"), p)
        branch = _diag_branch(diag["category"])
        return 4, "not_reproduced", "s4", {
            "reason": diag["why"], "diagnostic_category": diag["category"],
            "diagnostic_branch": branch, "pipeline_cause": branch in PIPELINE_BRANCHES,
            "verdicts": [{"kernel": r["kernel"], "verdict": r["verdict"]}
                         for r in nonbackground],
            "s3": s3_state,
        }
    if fuzz:
        return 2, "machine_dropped", "s4", {
            "reason": "S4 marked reported, but only background reports were present",
            "machine_reasons": [{"stage": "s4", "source": "4_fuzz/fuzz",
                                 "kind": "background_only", "reason": "no target checker or kmemleak report"}],
            "pipeline_cause": False, "s3": s3_state,
        }
    if reach and (reach.get("gate") in ("pass", "order_unconfirmed") or reach.get("strong_signal")):
        conclusion = ("s3_strong_signal" if reach.get("strong_signal") else
                      "s3_order_unconfirmed" if reach.get("gate") == "order_unconfirmed" else
                      "s3_pass")
        return 3, conclusion, "s3", {
            "reason": "S3 completed but this finished round has no S4 result for the candidate",
            "s3": s3_state, "pipeline_cause": True,
        }
    gu = _latest(given_up, cid)
    if gu:
        _fields(gu, ("cand_id", "kind", "why", "attempts"),
                "3_test/gate/given_up.jsonl")
        kind = str(gu["kind"])
        conclusion = ("s3_discard" if kind.lower() == "discard" else
                      "harness_language_missing" if kind == "harness_language_missing" else
                      "s3_cap_reached" if kind == "cap_reached" else
                      "s3_judge_invalid" if "judge" in kind else "s3_gave_up")
        judge_failed = any("judge" in str(((row.get("kind") or row.get("gate"))
                                            if isinstance(row, dict) else row) or "")
                           for row in (gu.get("attempts") or []))
        bundles = sorted((rd / "3_test/judge/bundles").glob(f"{cid}.*.json"))
        first_gate = (_json(bundles[-1]).get("first_failed_gate") if bundles else None)
        return 3, conclusion, "s3", {
            "reason": gu["why"], "give_up_kind": kind,
            "first_failed_gate": first_gate,
            "attempts": gu.get("attempts") or [],
            "pipeline_cause": ("judge" in kind or judge_failed
                               or kind in ("measure_failed", "lab_precondition",
                                           "harness_language_missing")),
        }
    reasons = _machine_reason(rd, cid, candidate, verdicts, unverifiable)
    if reasons:
        language = [r for r in reasons if r.get("kind") == "harness_language_missing"]
        if language:
            return 4, "harness_language_missing", "s2", {
                "reason": "; ".join(str(r.get("reason")) for r in language),
                "diagnostic_category": "harness_language_missing",
                "diagnostic_branch": "harness_language_missing",
                "machine_reasons": language, "pipeline_cause": True,
            }
        nlm = [r for r in reasons if r.get("kind") == "concurrency_inexpressible"]
        if nlm:
            return 4, "not_run", "s2", {
                "reason": "; ".join(str(r.get("reason")) for r in nlm),
                "diagnostic_category": "not_run", "diagnostic_branch": "not_run",
                "machine_reasons": nlm, "pipeline_cause": True,
            }
        stage = "s2" if any(r["stage"] == "s2" for r in reasons) else "s1_machine"
        pipeline = any(r.get("kind") in PIPELINE_BRANCHES for r in reasons)
        return 2, "machine_dropped", stage, {
            "reason": "; ".join(str(r.get("reason")) for r in reasons),
            "machine_reasons": reasons, "pipeline_cause": pipeline,
        }
    raise TableError(
        f"{cid}: no terminal evidence (state={candidate.get('state')!r}); "
        "expected S4, S3 given_up, or a machine-drop record")


def _conclusions(rd, round_state, bundles, prompt_manifest, triage_run, agents):
    candidates = _jsonl(rd / "1_llm/pool/candidates.jsonl")
    for i, candidate in enumerate(candidates, 1):
        _fields(candidate, ("cand_id", "state"),
                f"1_llm/pool/candidates.jsonl row {i}")
    by_cid = {r.get("cand_id"): r for r in candidates}
    if None in by_cid or len(by_cid) != len(candidates):
        raise TableError("1_llm/pool/candidates.jsonl has a missing or duplicate cand_id")
    merge_path = rd / "1_llm/merge/manifest.json"
    merge_by = (_json(merge_path).get("by_member") or {}) if merge_path.is_file() else {}

    def outcome(cid):
        representative = merge_by.get(cid, cid)
        candidate = by_cid.get(representative) or by_cid[cid]
        result = _candidate_outcome(rd, representative, candidate, verdicts,
                                    unverifiable, given_up, background_heads)
        review = candidate.get("card_review") or {}
        if any(review.get(k) for k in ("corrections", "warnings", "errors",
                                        "initial_errors", "repair_attempted")):
            result[3]["card_review"] = review
        if representative != cid:
            result[3]["inherited_from_representative"] = representative
        return result
    verdicts = _jsonl(rd / "1_llm/pool/verdicts.jsonl")
    unverifiable = _jsonl(rd / "1_llm/pool/unverifiable.jsonl")
    given_up = _jsonl(rd / "3_test/gate/given_up.jsonl", required=False)
    counter_path = rd / "1_llm/pool/counter.json"
    counter = _json(counter_path) if counter_path.is_file() else {"by_src": {}}
    try:
        background_heads = S4_ORACLE.frequent_heads(rd / "4_fuzz")
    except Exception as e:
        raise TableError(f"cannot derive S4 background report heads: {e}") from e
    rederived_ids = {cid for cid in by_cid if _is_rederived_candidate(rd, cid)}
    rows = []
    seen_ids = set()
    for bundle in bundles:
        _fields(bundle, ("bundle_id", "src_file", "hypothesis", "suspect_class",
                         "anchor", "ranges"), "1_llm/bundles/bundles.jsonl")
        bid = bundle["bundle_id"]
        hid = _stable_id("hyp", {k: bundle.get(k) for k in
                                  ("bundle_id", "src_file", "hypothesis", "suspect_class",
                                   "anchor", "ranges")})
        if hid in seen_ids:
            raise TableError(f"stable hypothesis ID collision: {hid}")
        seen_ids.add(hid)
        prompt = _prompt_for(bundle, prompt_manifest)
        template = _template_for(prompt, triage_run)
        hunts = _hunt_rows(rd, bid, agents)
        lead_refuted, lead_cids, nonconfirming_cids = [], set(), set()
        for agent, hunt in hunts.items():
            for i, finding in enumerate(hunt["findings"]):
                _fields(finding, ("confirms_lead",),
                        f"1_llm/hunt/{agent}/{bid}.json findings[{i}]")
                cid = _candidate_for_finding(rd, counter, bid, agent, i)
                (lead_cids if finding["confirms_lead"] else nonconfirming_cids).add(cid)
            for ref in hunt["refuted"]:
                _fields(ref, ("of", "reason", "evidence"),
                        f"1_llm/hunt/{agent}/{bid}.json refuted")
                if ref["of"] == "lead":
                    lead_refuted.append({"agent": agent, "reason": ref["reason"],
                                         "evidence": ref["evidence"]})
        details = []
        for cid in sorted(lead_cids):
            if cid not in by_cid:
                raise TableError(f"{bid}: confirming candidate {cid} is absent from candidates.jsonl")
            order, conclusion, stage, detail = outcome(cid)
            details.append((order, conclusion, stage, cid, detail))
        if details:
            judged = [x for x in details if x[1] != "not_run"]
            pool = judged or details
            best_order = max(x[0] for x in pool)
            best = [x for x in pool if x[0] == best_order]
            conclusion, stage = best[0][1], best[0][2]
            if any(x[1] != conclusion for x in best):
                raise TableError(f"{bid}: candidates at the same furthest stage disagree")
            reason = "; ".join(f"{x[3]}: {x[4]['reason']}" for x in best)
            terminal = [{"cand_id": x[3], **x[4]} for x in best]
            pipeline_cause = any(x[4].get("pipeline_cause") for x in best)
        else:
            if lead_refuted:
                conclusion, stage = "lens_refuted", "s1_lens"
                reason = "; ".join(f"{x['agent']}: {x['reason']}" for x in lead_refuted)
                terminal = lead_refuted
            else:
                conclusion, stage = "hypothesis_unjudged", "s1_lens"
                reason = "no lens confirmed or explicitly refuted the hypothesis"
                terminal = []
            pipeline_cause = False
        nonconfirming = []
        for cid in sorted(nonconfirming_cids):
            if cid not in by_cid:
                raise TableError(f"{bid}: non-confirming candidate {cid} is absent from candidates.jsonl")
            _order, other_conclusion, other_stage, detail = outcome(cid)
            nonconfirming.append({"cand_id": cid, "confirms_lead": False,
                                  "conclusion": other_conclusion,
                                  "furthest_stage": other_stage, **detail})
        rows.append({
            "round": round_state["round"],
            "hypothesis_id": hid,
            "bundle_id": bid,
            "source_file": bundle["src_file"],
            "hypothesis": bundle["hypothesis"],
            "suspect_class": bundle["suspect_class"],
            "conclusion": conclusion,
            "furthest_stage": stage,
            "reason": reason,
            "pipeline_cause": pipeline_cause,
            "candidate_ids": sorted(lead_cids),
            "not_run_candidates": [
                {"cand_id": x[3], "furthest_stage": x[2], **x[4]}
                for x in details if x[1] == "not_run"],
            "nonconfirming_candidates": nonconfirming,
            "terminal_evidence": terminal,
            "template": template,
        })
    attached = {cid for row in rows for cid in row["candidate_ids"]}
    attached.update(x["cand_id"] for row in rows for x in row["nonconfirming_candidates"])
    missing = sorted(set(by_cid) - attached - rederived_ids)
    if missing:
        raise TableError(f"candidates.jsonl candidates are not attached to any hypothesis row: {missing}")
    return rows


def _overlaps(rng, row):
    line = rng.get("line")
    rline = row.get("line")
    return (rng.get("file") == row.get("file") and isinstance(line, list)
            and len(line) == 2 and isinstance(rline, list) and len(rline) == 2
            and not (rline[1] < line[0] or rline[0] > line[1]))


def _round_agents(rd, state):
    agents = tuple(state.get("agents") or [
        name for name in AGENTS if (pathlib.Path(rd) / "1_llm/hunt" / name).is_dir()])
    unknown = sorted(set(agents) - set(AGENTS))
    if not agents or unknown or len(set(agents)) != len(agents):
        raise TableError(f"invalid round agents: {agents} (unknown: {unknown})")
    return agents


def series_rounds(round_dir, state=None, agents=None):
    rd = pathlib.Path(round_dir).resolve()
    state = state or _json(rd / "round.json")
    agents = tuple(agents or _round_agents(rd, state))
    current = int(state.get("round") or 0)
    out = []
    for candidate in sorted(rd.parent.glob("round-*"),
                            key=lambda path: int(path.name.split("-")[-1])
                            if path.name.split("-")[-1].isdigit() else 10 ** 9):
        suffix = candidate.name.split("-")[-1]
        if not suffix.isdigit() or int(suffix) > current:
            continue
        path = candidate / "round.json"
        if not path.is_file():
            continue
        other = _json(path)
        if other.get("state") != "done" or other.get("select") != state.get("select"):
            continue
        try:
            other_agents = _round_agents(candidate, other)
        except TableError:
            continue
        if set(other_agents) == set(agents):
            out.append(candidate.resolve())
    if rd not in out and state.get("state") == "done":
        raise TableError(f"{rd}: the current round was not found in its own series")
    return out


def _selected_surface(surface, prompt_manifest):
    selected = set()
    for i, prompt in enumerate(prompt_manifest, 1):
        _fields(prompt, ("prompt", "file"), f"triage_prompts/manifest.jsonl row {i}")
        selected.add(prompt["file"])
    if not selected:
        raise TableError("triage_prompts/manifest.jsonl contains no selected files")
    return [row for row in surface if row["file"] in selected], sorted(selected)


def _coverage_keys(bundles, selected_rows):
    cited = set()
    for bundle in bundles:
        bundle_classes = bundle.get("suspect_class") or []
        unknown = sorted(set(bundle_classes) - set(CLASSES))
        if unknown:
            raise TableError(f"{bundle.get('bundle_id')}: unknown suspect classes {unknown}")
        for row in selected_rows:
            if any(_overlaps(rng, row) for rng in (bundle.get("ranges") or [])):
                cited.update((row["file"], row["fn"], cls) for cls in bundle_classes)
    return cited


def _focus_status(rd, surface, prompt_manifest, classes, series):
    selected_rows, _ = _selected_surface(surface, prompt_manifest)
    catalogue = {}
    for row in selected_rows:
        for cls in classes:
            gap_id = _stable_id("gap", {"file": row["file"], "function": row["fn"],
                                         "suspect_class": cls})
            catalogue[gap_id] = (row["file"], row["fn"], cls)
    filled = {}
    for round_path in series:
        bundles = _jsonl(round_path / "1_llm/bundles/bundles.jsonl")
        for key in _coverage_keys(bundles, selected_rows):
            filled.setdefault(key, int(_json(round_path / "round.json")["round"]))
    focus_path = pathlib.Path(rd) / "template/focus.json"
    focus = _json(focus_path) if focus_path.is_file() else {"fragments": []}
    out = []
    for fragment in focus.get("fragments") or []:
        gaps = []
        for gap_id in fragment.get("evidence_ids") or []:
            key = catalogue.get(gap_id)
            if key is None:
                if str(gap_id).startswith("gap-"):
                    gaps.append({"gap_id": gap_id, "still_blank": None,
                                 "filled_round": None, "status": "not_in_selected_surface"})
                continue
            filled_round = filled.get(key)
            gaps.append({"gap_id": gap_id, "still_blank": filled_round is None,
                         "filled_round": filled_round})
        out.append({
            "fragment_id": fragment.get("id"),
            "file": fragment.get("file"),
            "suspect_class": fragment.get("suspect_class") or [],
            "gap_count": len(gaps),
            "blank_gaps": sum(row.get("still_blank") is True for row in gaps),
            "gaps": gaps,
        })
    return out


def _s0_blanks(round_state, bundles, surface, prompt_manifest, classes):
    selected_rows, selected = _selected_surface(surface, prompt_manifest)
    cited = _coverage_keys(bundles, selected_rows)
    out = []
    seen_ids = set()
    for row in sorted(selected_rows, key=lambda r: (r["file"], r["line"], r["fn"])):
        score = pool.s0_location_score(row)
        label = "bypass" if row.get("bypass") else (
            row.get("gate") if row.get("gate") in ("G0", "G1", "G2") else "unknown")
        for cls in classes:
            key = (row["file"], row["fn"], cls)
            if key in cited:
                continue
            gap_id = _stable_id("gap", {"file": row["file"], "function": row["fn"],
                                         "suspect_class": cls})
            if gap_id in seen_ids:
                raise TableError(f"duplicate S0 function/class or gap ID: {gap_id}")
            seen_ids.add(gap_id)
            out.append({
                "round": round_state["round"],
                "gap_id": gap_id,
                "file": row["file"], "function": row["fn"], "line": row["line"],
                "suspect_class": cls,
                "s0_position": {"label": label, "score": score,
                                "gate": row.get("gate"), "bypass": row.get("bypass")},
            })
    return out, sorted(selected)


def build(round_dir, surface_path=None):
    rd = pathlib.Path(round_dir).resolve()
    state = _json(rd / "round.json")
    _fields(state, ("round", "state", "select"), rd / "round.json")
    if state["state"] != "done":
        raise TableError(f"{rd}: round state is {state['state']!r}, expected 'done'")
    bundles = _jsonl(rd / "1_llm/bundles/bundles.jsonl")
    if not bundles:
        raise TableError("the completed round has no hypotheses in bundles.jsonl")
    prompt_manifest = _jsonl(rd / "1_llm/triage_prompts/manifest.jsonl")
    triage_run = _json(rd / "1_llm/triage/run.json")
    template_manifest = _json(rd / "template/manifest.json")
    _fields(template_manifest, ("template_version", "template_hash", "agents_hash", "slot_ids"),
            rd / "template/manifest.json")
    surface = _jsonl(surface_path or PREP / "surface.jsonl")
    for i, row in enumerate(surface):
        _fields(row, ("file", "fn", "line", "gate", "bypass", "e3"),
                f"surface.jsonl row {i + 1}")
    agents = _round_agents(rd, state)
    series = series_rounds(rd, state, agents)
    series_bundles = []
    for round_path in series:
        series_bundles.extend(_jsonl(round_path / "1_llm/bundles/bundles.jsonl"))
    conclusions = _conclusions(rd, state, bundles, prompt_manifest, triage_run, agents)
    blanks, selected = _s0_blanks(
        state, series_bundles, surface, prompt_manifest, agents)
    focus_status = _focus_status(rd, surface, prompt_manifest, agents, series)
    ctext, btext, ftext = (
        _dump_rows(conclusions), _dump_rows(blanks), _dump_rows(focus_status))
    manifest = {
        "format_version": 2,
        "round": state["round"],
        "select": state["select"],
        "agents": list(agents),
        "series_rounds": [path.name for path in series],
        "selected_s0_files": selected,
        "counts": {"hypotheses": len(conclusions), "s0_blanks": len(blanks),
                   "focus_fragments": len(focus_status)},
        "hashes": {"conclusions.jsonl": _file_hash(ctext),
                   "s0_blanks.jsonl": _file_hash(btext),
                   "focus_status.jsonl": _file_hash(ftext)},
        "sources": {
            "hypotheses": "1_llm/bundles/bundles.jsonl",
            "template_usage": "1_llm/triage/run.json",
            "lens_results": "1_llm/hunt/<agent>/<bundle>.json",
            "machine_verdicts": "1_llm/pool/{candidates,verdicts,unverifiable}.jsonl",
            "s3_give_up": "3_test/gate/given_up.jsonl",
            "s4_results": "4_fuzz/fuzz/<candidate>.<kernel>.json",
            "diagnosis": "diag/<candidate>.json",
            "s0_selection": "1_llm/triage_prompts/manifest.jsonl",
            "s0": "0_Pipeline_Preparation/surface.jsonl",
            "focus": "template/focus.json",
            "series_rounds": "sibling completed rounds with the same select and agents",
        },
    }
    out = rd / "meta"
    _atomic(out / "conclusions.jsonl", ctext)
    _atomic(out / "s0_blanks.jsonl", btext)
    _atomic(out / "focus_status.jsonl", ftext)
    _atomic(out / "manifest.json", json.dumps(manifest, ensure_ascii=False,
                                               indent=2, sort_keys=True) + "\n")
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("round_dir", help="a completed runs/round-N directory")
    args = ap.parse_args(argv)
    try:
        manifest = build(args.round_dir)
    except (OSError, TableError, ValueError) as e:
        print(f"!! round meta: {e}", file=sys.stderr)
        return 1
    c = manifest["counts"]
    print(f"round {manifest['round']}: {c['hypotheses']} conclusions · "
          f"{c['s0_blanks']} S0 blanks -> {pathlib.Path(args.round_dir) / 'meta'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
