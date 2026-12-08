#!/usr/bin/env python3
import argparse
import collections
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
S1 = HERE.parent
ROOT = S1.parent
S2_BIN = ROOT / "2_LLM_Harness_Seed_Generator/bin"
S4_BIN = ROOT / "4_Targeted_Fuzzing/bin"
sys.path.insert(0, str(S2_BIN))
import build_harness as S2_BUILD
sys.path.insert(0, str(S4_BIN))
import oracle as S4_ORACLE
LAB_JSON = pathlib.Path(os.environ.get("LAB_JSON", ROOT / "0_Pipeline_Preparation/lab.json"))
_SURFACE_ROWS = None


def _surface_rows():
    global _SURFACE_ROWS
    if _SURFACE_ROWS is None:
        _SURFACE_ROWS = S2_BUILD.load_surface()[1]
    return _SURFACE_ROWS


def _policy_kinds():
    data = json.loads(LAB_JSON.read_text(encoding="utf-8"))
    return set((data.get("oracle_policy") or {}).get("kinds") or [])


def _trigger_function(card):
    point = card.get("trigger_point") or {}
    file, line = point.get("file"), point.get("line")
    if file and line is not None:
        function = S2_BUILD.fn_at(_surface_rows(), file, line)
        return function, "resolved" if function else "not_found"
    function = point.get("function")
    return (function, "declared") if function else (None, "missing_file_or_line")


def read_jsonl(path):
    p = pathlib.Path(path)
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]



def _card(row):
    return row.get("card") or row.get("hypothesis") or {}


def _candidate(round_dir, cid):
    path = pathlib.Path(round_dir) / "1_llm/pool/inbox" / f"{cid}.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _round_name(round_dir):
    path = pathlib.Path(round_dir) / "round.json"
    try:
        number = json.loads(path.read_text(encoding="utf-8")).get("round")
        return f"round-{number}" if number is not None else pathlib.Path(round_dir).name
    except (OSError, ValueError):
        return pathlib.Path(round_dir).name


def prior_round_dirs(out):
    current = pathlib.Path(out).resolve().parents[1]
    try:
        number = int(json.loads((current / "round.json").read_text())["round"])
    except (OSError, ValueError, KeyError, TypeError):
        number = None
    rows = []
    for path in current.parent.glob("round-*"):
        try:
            old = int(json.loads((path / "round.json").read_text())["round"])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if path.resolve() != current and number is not None and old < number:
            rows.append(path.resolve())
    for value in (os.environ.get("PRIOR_ROUNDS") or "").split(","):
        if value.strip():
            rows.append(pathlib.Path(value.strip()).resolve())
    return sorted(dict.fromkeys(p for p in rows if p.is_dir()), key=str)


def _report_functions(report, attribution, candidate):
    out = set(report.get("head_fns") or [])
    out.update(report.get("target_hit") or [])
    out.update(report.get("anchor_fns") or [])
    for hit in report.get("scope_hit") or []:
        out.add(hit.get("fn") if isinstance(hit, dict) else hit)
    head = str(report.get("head") or "")
    match = re.search(r"@\s+(?:kretprobe|kprobe):([A-Za-z_][A-Za-z0-9_]*)", head)
    if match:
        out.add(match.group(1))
    if " in " in head:
        for part in head.split(" in ", 1)[1].split(" / "):
            match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", part)
            if match:
                out.add(match.group(1))
    if attribution == "target":
        card = _card(candidate)
        out.add((card.get("location") or {}).get("function"))
        trigger_function, _status = _trigger_function(card)
        out.add(trigger_function)
    return sorted(x for x in out if x)
def _description(candidate):
    card = _card(candidate)
    hypothesis = candidate.get("hypothesis") or {}
    observation = card.get("expected_observation") or {}
    values = [
        (card.get("trigger_point") or {}).get("condition"),
        card.get("race_consequence"),
        hypothesis.get("statement") or hypothesis.get("mechanism"),
        observation.get("what") or observation.get("match"),
    ]
    return [" ".join(str(x).split())[:360]
            for x in dict.fromkeys(x for x in values if x)][:2]

def _entry(candidate):
    card = _card(candidate)
    entry = card.get("entry") or {}
    parts = [entry.get(x) for x in ("program", "version", "procedure", "op")]
    summary = "/".join(str(x) for x in parts if x)
    requests = [x.get("request") for x in card.get("request_sketch") or []
                if isinstance(x, dict) and x.get("request")]
    return "; ".join(([summary] if summary else []) + requests[:3])[:600]


def known_reports(round_dirs):
    occurrences = collections.defaultdict(list)
    allowed_kinds = _policy_kinds()
    for round_dir in round_dirs:
        round_dir = pathlib.Path(round_dir)
        fuzz = round_dir / "4_fuzz/fuzz"
        for path in sorted(fuzz.glob("*.json")) if fuzz.is_dir() else []:
            bits = path.name.split(".")
            if len(bits) != 3 or bits[1] not in ("kasan", "kcsan", "kmsan"):
                continue
            try:
                result = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            cid = result.get("cand_id") or bits[0]
            candidate = _candidate(round_dir, cid)
            for key, attribution in (("target_reports", "target"),
                                     ("in_scope_reports", "in_scope")):
                for report in result.get(key) or []:
                    oracle_kind = report.get("oracle_kind")
                    if oracle_kind not in allowed_kinds:
                        continue
                    head = str(report.get("head") or "").strip()
                    if not head:
                        text = str(report.get("text") or "").strip().splitlines()
                        head = text[0] if text else ""
                    normalized_head = S4_ORACLE.norm_head(head)
                    if not normalized_head:
                        continue
                    functions = _report_functions(report, attribution, candidate)
                    card = _card(candidate)
                    location = dict(card.get("location") or {})
                    if attribution == "in_scope":
                        hit = next((x for x in report.get("scope_hit") or []
                                    if isinstance(x, dict)), {})
                        location = {"file": hit.get("file"), "line": None,
                                    "function": hit.get("fn")}
                    trigger_point = dict(card.get("trigger_point") or {})
                    trigger_function, trigger_lookup = _trigger_function(card)
                    trigger_point["function"] = trigger_function
                    trigger_point["function_lookup"] = trigger_lookup
                    occurrences[normalized_head].append({
                        "round": _round_name(round_dir), "round_dir": str(round_dir),
                        "candidate_id": cid, "kernel": result.get("kernel") or bits[1],
                        "attribution": attribution, "oracle_kind": oracle_kind,
                        "report_head": head, "functions": functions,
                        "defect_location": location,
                        "trigger_point": trigger_point,
                        "entry_request": _entry(candidate),
                        "description": _description(candidate),
                    })
    out = []
    for normalized_head, sources in sorted(occurrences.items()):
        sources.sort(key=lambda x: (x["attribution"] != "target", x["round"],
                                    x["candidate_id"], x["kernel"]))
        unique_sources = []
        seen_sources = set()
        for source in sources:
            key = tuple(source[x] for x in ("round_dir", "candidate_id",
                                             "kernel", "attribution"))
            if key not in seen_sources:
                seen_sources.add(key)
                unique_sources.append(source)
        first = sources[0]
        out.append({
            "known_report": first["candidate_id"], "round": first["round"],
            "report_head": first["report_head"],
            "normalized_head": normalized_head,
            "oracle_kinds": sorted({x["oracle_kind"] for x in sources}),
            "report_functions": sorted({fn for x in sources for fn in x["functions"]}),
            "defect_location": first["defect_location"],
            "trigger_point": first["trigger_point"],
            "entry_request": first["entry_request"],
            "description": first["description"],
            "sources": [{k: x[k] for k in ("round", "round_dir", "candidate_id",
                                             "kernel", "attribution", "oracle_kind")}
                        for x in unique_sources],
        })
    return out


def candidate_function_info(row):
    card = _card(row)
    trigger_function, trigger_lookup = _trigger_function(card)
    functions = {x for x in ((card.get("location") or {}).get("function"),
                             trigger_function) if x}
    return {"functions": sorted(functions), "trigger_function": trigger_function,
            "trigger_lookup": trigger_lookup}


def candidate_functions(row):
    return set(candidate_function_info(row)["functions"])


def known_function_match(row, known):
    return bool(candidate_functions(row) & set(known.get("report_functions") or []))

def hydrate(rows, inbox):
    root = pathlib.Path(inbox)
    out = []
    for state in rows:
        if state.get("card") or state.get("hypothesis"):
            out.append(state)
            continue
        p = root / f"{state['cand_id']}.json"
        if not p.is_file():
            out.append(state)
            continue
        full = json.loads(p.read_text(encoding="utf-8"))
        full.update({k: v for k, v in state.items()
                     if k in ("state", "rank", "merged_into", "merged_from", "verdicts")})
        out.append(full)
    return out


def location(row):
    card = row.get("card") or {}
    return card.get("location") or (row.get("hypothesis") or {}).get("location") or {}


def compact(row):
    card = row.get("card") or {}
    hyp = row.get("hypothesis") or {}
    loc = location(row)
    tp = card.get("trigger_point") or hyp.get("trigger_point") or loc
    ent = card.get("entry") or {}
    entry = "/".join(str(ent.get(x) or "-") for x in ("program", "version", "procedure", "op"))
    if entry == "-/-/-/-":
        entry = "; ".join(f"{x.get('prog')}:{x.get('proc')}" for x in hyp.get("trigger") or []) or "unknown"
    obs = card.get("expected_observation") or {}
    mechanism = (hyp.get("statement") or hyp.get("mechanism")
                 or (card.get("trigger_point") or {}).get("condition")
                 or hyp.get("missing_check") or hyp.get("impact")
                 or hyp.get("target_value") or obs)
    if isinstance(mechanism, dict):
        mechanism = ": ".join(str(x) for x in
                              (mechanism.get("kind"), mechanism.get("what")) if x)
    return {
        "id": row["cand_id"],
        "file": loc.get("file"), "line": loc.get("line"),
        "function": loc.get("function") or hyp.get("function"),
        "class": loc.get("class") or hyp.get("class"),
        "trigger_point": f"{tp.get('file')}:{tp.get('line')}",
        "entry": entry,
        "mechanism": " ".join(str(mechanism).split())[:360],
    }


def chunks(cards, limit=250, char_limit=360000, overlap=12):
    cards = sorted(cards, key=lambda c: (str(c.get("file")), str(c.get("function")), c["id"]))
    groups = []
    cur = []
    cur_chars = 0
    for c in cards:
        n = len(json.dumps(c, ensure_ascii=False)) + 1
        if cur and (len(cur) >= limit or cur_chars + n > char_limit):
            groups.append(cur)
            cur = cur[-overlap:]
            cur_chars = sum(len(json.dumps(x, ensure_ascii=False)) + 1 for x in cur)
        cur.append(c)
        cur_chars += n
    if cur:
        groups.append(cur)
    return groups


def prompt_scan(cards, known):
    body = "\n".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) for x in cards)
    prior = ""
    if known:
        prior = ("\nAlready reported defects follow. For each current candidate, add a "
                 "known_duplicates row only when it has the same root cause. Cite both code "
                 "locations in evidence.\n"
                 + "\n".join(json.dumps(x, ensure_ascii=False, separators=(",", ":"))
                               for x in known) + "\n")
    return ("Propose only likely same-root-cause duplicate groups from the complete compact-card "
            "window below. Different entry paths may merge only at the same trigger point and mechanism. "
            "Do not group merely similar functions.\n" + prior + "\nCurrent candidates:\n" + body + "\n")


def prompt_confirm(rows, scan_reasons):
    return ("Confirm whether every candidate below is the same root defect. Select the most complete "
            "representative, preferring E3-confirmed evidence. Scan reasons: "
            + json.dumps(scan_reasons, ensure_ascii=False) + "\n\n"
            + "If the whole proposal is not one root cause, return any smaller groups that do "
              "meet exactly the same same-trigger-point and same-root-cause test. Leave all other "
              "candidates as singletons. Set known_report to null and evidence to an empty array.\n\n"
            + "\n".join(json.dumps(x, ensure_ascii=False) for x in rows) + "\n")


def prompt_known_confirm(row, known, scan_evidence):
    return ("Confirm whether this current candidate has the same root defect as any already reported "
            "defect below. The same faulty behavior is a duplicate even through a different entry request; "
            "nearby but different causes are not. If confirmed, set same_root_cause=true, known_report to "
            "the previous candidate ID, and evidence to two file:line citations, one from each side. "
            "Otherwise set known_report=null and evidence=[]. representative_id is null and subgroups is []. "
            "Scan evidence: " + json.dumps(scan_evidence, ensure_ascii=False) + "\n\nCurrent candidate:\n"
            + json.dumps(row, ensure_ascii=False) + "\n\nAlready reported defect(s):\n"
            + "\n".join(json.dumps(x, ensure_ascii=False) for x in known) + "\n")

def confirmed_groups(answer, proposed):
    proposed = list(proposed)
    valid = set(proposed)
    if answer.get("same_root_cause"):
        rep = answer.get("representative_id")
        if rep not in valid:
            raise ValueError("the representative is not in the proposed group")
        return [{"representative": rep, "members": proposed,
                 "reason": answer.get("reason") or "confirmed same root cause"}]
    out, seen = [], set()
    for i, sub in enumerate(answer.get("subgroups") or []):
        members = list(dict.fromkeys(sub.get("member_ids") or []))
        rep = sub.get("representative_id")
        if len(members) < 2 or not set(members) <= valid:
            raise ValueError(f"subgroups[{i}] has unknown members or fewer than two")
        if rep not in members:
            raise ValueError(f"subgroups[{i}] representative is not a member")
        if seen & set(members):
            raise ValueError(f"subgroups[{i}] overlaps another subgroup")
        if not str(sub.get("reason") or "").strip():
            raise ValueError(f"subgroups[{i}] has no reason")
        seen.update(members)
        out.append({"representative": rep, "members": members,
                    "reason": sub["reason"]})
    return out


def run_codex(role, prompts, out, label):
    out.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("LABEL", label)
    env.setdefault("TOKENS", str(out.parent / "tokens.jsonl"))
    cp = subprocess.run(["bash", str(S1 / "bin/run_codex.sh"), role,
                         str(prompts), str(out)], env=env)
    if cp.returncode:
        raise RuntimeError(f"{role} failed with exit {cp.returncode}")


def union_components(proposals):
    parent = {}
    reasons = collections.defaultdict(list)
    def find(x):
        parent.setdefault(x, x)
        if parent[x] != x:
            parent[x] = find(parent[x])
        return parent[x]
    def join(a, b):
        a, b = find(a), find(b)
        if a != b:
            parent[b] = a
    for members, reason in proposals:
        for x in members[1:]:
            join(members[0], x)
        for x in members:
            reasons[x].append(reason)
    by = collections.defaultdict(set)
    for x in parent:
        by[find(x)].add(x)
    return [(sorted(xs), sorted({r for x in xs for r in reasons[x]})) for xs in by.values()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", required=True, help="folded candidates.jsonl")
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="s1-merge")
    ap.add_argument("--prepared-only", action="store_true")
    ap.add_argument("--include-all", action="store_true",
                    help="offline audit of a completed pool; include terminal states too")
    ap.add_argument("--inbox", default="",
                    help="candidate inbox for hydrating compact completed-pool rows")
    a = ap.parse_args()
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    prior = prior_round_dirs(out)
    known = known_reports(prior)
    (out / "known_reports.jsonl").write_text(
        "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in known),
        encoding="utf-8")
    known_by = collections.defaultdict(list)
    for report in known:
        known_by[report["known_report"]].append(report)
    rows = read_jsonl(a.candidates)
    inbox = pathlib.Path(a.inbox) if a.inbox else pathlib.Path(a.candidates).parent / "inbox"
    if inbox.is_dir():
        rows = hydrate(rows, inbox)
    if not a.include_all:
        rows = [r for r in rows if r.get("state", "ready") == "ready"]
    by_id = {r["cand_id"]: r for r in rows}
    cards = [compact(r) for r in rows]
    pscan = out / "scan-prompts"
    pscan.mkdir(exist_ok=True)
    windows = chunks(cards)
    for i, win in enumerate(windows, 1):
        (pscan / f"scan-{i:03d}.md").write_text(prompt_scan(win, known), encoding="utf-8")
    prep = {"candidate_count": len(rows), "scan_windows": len(windows),
            "prior_rounds": [str(x) for x in prior], "known_reports": len(known),
            "candidate_sha256": hashlib.sha256(pathlib.Path(a.candidates).read_bytes()).hexdigest()}
    (out / "prepared.json").write_text(json.dumps(prep, indent=2), encoding="utf-8")
    if a.prepared_only:
        print(json.dumps(prep))
        return
    if not rows:
        manifest = {"version": 1, "pre_count": 0, "post_count": 0,
                    "groups": [], "by_member": {}, "known_duplicates": [],
                    "known_duplicate_by_member": {}}
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        (out / "failures.jsonl").write_text("", encoding="utf-8")
        (out / "groups.jsonl").write_text("", encoding="utf-8")
        (out / "known_duplicates.jsonl").write_text("", encoding="utf-8")
        print("merge: 0 -> 0; no LLM call")
        return

    sdir = out / "scan"
    run_codex("merge_scan", pscan, sdir, a.label)
    proposals = []
    known_proposals = {}
    failures = []
    valid = set(by_id)
    for p in sorted(sdir.glob("scan-*.json")):
        answer = json.loads(p.read_text(encoding="utf-8"))
        for g in answer.get("groups") or []:
            ids = list(dict.fromkeys(g.get("member_ids") or []))
            bad = sorted(set(ids) - valid)
            if len(ids) < 2 or bad:
                failures.append({"stage": "scan", "file": p.name, "members": ids,
                                 "reason": f"invalid group; unknown={bad}"})
            else:
                proposals.append((ids, g["reason"]))
        for item in answer.get("known_duplicates") or []:
            cid, kid = item.get("candidate_id"), item.get("known_report")
            if cid not in valid or kid not in known_by:
                failures.append({"stage": "scan-known", "file": p.name,
                                 "candidate_id": cid, "known_report": kid,
                                 "reason": "unknown current candidate or prior report"})
                continue
            known_proposals[(cid, kid)] = item.get("evidence") or []

    components = union_components(proposals)
    pconfirm = out / "confirm-prompts"
    pconfirm.mkdir(exist_ok=True)
    component_by_name = {}
    for i, (ids, reasons) in enumerate(sorted(components), 1):
        name = f"group-{i:04d}"
        component_by_name[name] = ids
        (pconfirm / f"{name}.md").write_text(
            prompt_confirm([by_id[x] for x in ids], reasons), encoding="utf-8")
    known_by_name = {}
    for i, ((cid, kid), evidence) in enumerate(sorted(known_proposals.items()), 1):
        name = f"known-{i:04d}"
        known_by_name[name] = (cid, kid)
        (pconfirm / f"{name}.md").write_text(
            prompt_known_confirm(by_id[cid], known_by[kid], evidence), encoding="utf-8")
    cdir = out / "confirm"
    if component_by_name or known_by_name:
        run_codex("merge_confirm", pconfirm, cdir, a.label)

    claimed = set()
    groups = []
    for name, ids in component_by_name.items():
        p = cdir / f"{name}.json"
        try:
            ans = json.loads(p.read_text(encoding="utf-8"))
            accepted = confirmed_groups(ans, ids)
            for j, sub in enumerate(accepted, 1):
                rep, members = sub["representative"], sub["members"]
                groups.append({"representative": rep, "members": members,
                               "merged_from": [x for x in members if x != rep],
                               "reason": sub["reason"],
                               "source": name if len(accepted) == 1 else f"{name}/subgroup-{j}"})
                claimed.update(members)
            if not accepted:
                raise ValueError(ans.get("reason") or "group was not confirmed")
        except Exception as exc:
            failures.append({"stage": "confirm", "group": name, "members": ids,
                             "reason": str(exc)})
    for cid in sorted(valid - claimed):
        groups.append({"representative": cid, "members": [cid], "merged_from": [],
                       "reason": "not confirmed as a duplicate", "source": "singleton"})

    seen = [x for g in groups for x in g["members"]]
    if len(seen) != len(set(seen)) or set(seen) != valid:
        raise RuntimeError("merge partition is not exact: every candidate must occur once")
    group_for = {x: g for g in groups for x in g["members"]}
    known_results = []
    accepted_representatives = set()
    for name, (cid, kid) in known_by_name.items():
        function_info = candidate_function_info(by_id[cid])
        row = {"candidate_id": cid, "known_report": kid, "accepted": False,
               "members": group_for[cid]["members"], "evidence": [],
               "proposed_reports": [
                   {k: item[k] for k in ("round", "known_report", "report_head",
                                         "report_functions")}
                   for item in known_by[kid]],
               "function_check": {
                   "current_functions": function_info["functions"],
                   "trigger_function": function_info["trigger_function"],
                   "trigger_lookup": function_info["trigger_lookup"],
                   "prior_functions": sorted({fn for item in known_by[kid]
                                               for fn in item["report_functions"]}),
               },
               "machine_why": "the confirmer did not find the same root cause"}
        try:
            answer = json.loads((cdir / f"{name}.json").read_text(encoding="utf-8"))
            if answer.get("same_root_cause"):
                if answer.get("known_report") != kid:
                    raise ValueError("the confirmer returned a different prior candidate")
                evidence = answer.get("evidence") or []
                if len(evidence) < 2:
                    raise ValueError("confirmation evidence must cite both code locations")
                matches = [item for item in known_by[kid]
                           if known_function_match(by_id[cid], item)]
                if not matches:
                    row["machine_why"] = (
                        "rejected: neither current location nor trigger function matches "
                        "a function in the prior report")
                else:
                    report = matches[0]
                    rep = group_for[cid]["representative"]
                    if rep in accepted_representatives:
                        row["machine_why"] = "the merged group already maps to a prior report"
                    else:
                        accepted_representatives.add(rep)
                        row.update({"accepted": True, "representative_id": rep,
                                    "evidence": evidence,
                                    "machine_why": "confirmed by the agent and function match",
                                    "known": {k: report[k] for k in
                                              ("round", "known_report", "report_head",
                                               "defect_location", "trigger_point")}})
            known_results.append(row)
        except Exception as exc:
            row["machine_why"] = f"invalid confirmation: {exc}"
            known_results.append(row)
            failures.append({"stage": "confirm-known", "group": name,
                             "candidate_id": cid, "known_report": kid,
                             "reason": str(exc)})

    accepted_known = [x for x in known_results if x["accepted"]]
    known_member_map = {member: row["known_report"] for row in accepted_known
                        for member in row["members"]}
    manifest = {"version": 1, "pre_count": len(valid), "post_count": len(groups),
                "groups": sorted(groups, key=lambda g: g["representative"]),
                "by_member": {x: g["representative"] for g in groups for x in g["members"]},
                "known_duplicates": accepted_known,
                "known_duplicate_by_member": known_member_map}
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "failures.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in failures), encoding="utf-8")
    (out / "groups.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in manifest["groups"]), encoding="utf-8")
    (out / "known_duplicates.jsonl").write_text(
        "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in known_results),
        encoding="utf-8")
    print(f"merge: {len(valid)} -> {len(groups)}; confirmed groups "
          f"{sum(len(g['members']) > 1 for g in groups)}; known duplicates "
          f"{len(known_member_map)}; failures {len(failures)}")


if __name__ == "__main__":
    main()
