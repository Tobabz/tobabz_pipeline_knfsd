#!/usr/bin/env python3
import argparse
import collections
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
S1 = HERE.parent


def read_jsonl(path):
    p = pathlib.Path(path)
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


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


def prompt_scan(cards):
    body = "\n".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) for x in cards)
    return ("Propose only likely same-root-cause duplicate groups from the complete compact-card "
            "window below. Different entry paths may merge only at the same trigger point and mechanism. "
            "Do not group merely similar functions.\n\n" + body + "\n")


def prompt_confirm(rows, scan_reasons):
    return ("Confirm whether every candidate below is the same root defect. Select the most complete "
            "representative, preferring E3-confirmed evidence. Scan reasons: "
            + json.dumps(scan_reasons, ensure_ascii=False) + "\n\n"
            + "\nIf the whole proposal is not one root cause, return any smaller groups that do "
              "meet exactly the same same-trigger-point and same-root-cause test. Leave all other "
              "candidates as singletons.\n\n"
            + "\n".join(json.dumps(x, ensure_ascii=False) for x in rows) + "\n")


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
        (pscan / f"scan-{i:03d}.md").write_text(prompt_scan(win), encoding="utf-8")
    prep = {"candidate_count": len(rows), "scan_windows": len(windows),
            "candidate_sha256": hashlib.sha256(pathlib.Path(a.candidates).read_bytes()).hexdigest()}
    (out / "prepared.json").write_text(json.dumps(prep, indent=2), encoding="utf-8")
    if a.prepared_only:
        print(json.dumps(prep))
        return
    if not rows:
        manifest = {"version": 1, "pre_count": 0, "post_count": 0,
                    "groups": [], "by_member": {}}
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        (out / "failures.jsonl").write_text("", encoding="utf-8")
        (out / "groups.jsonl").write_text("", encoding="utf-8")
        print("merge: 0 -> 0; no LLM call")
        return

    sdir = out / "scan"
    run_codex("merge_scan", pscan, sdir, a.label)
    proposals = []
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

    components = union_components(proposals)
    pconfirm = out / "confirm-prompts"
    pconfirm.mkdir(exist_ok=True)
    component_by_name = {}
    for i, (ids, reasons) in enumerate(sorted(components), 1):
        name = f"group-{i:04d}"
        component_by_name[name] = ids
        (pconfirm / f"{name}.md").write_text(
            prompt_confirm([by_id[x] for x in ids], reasons), encoding="utf-8")
    cdir = out / "confirm"
    if components:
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
        except Exception as e:
            failures.append({"stage": "confirm", "group": name, "members": ids,
                             "reason": str(e)})
    for cid in sorted(valid - claimed):
        groups.append({"representative": cid, "members": [cid], "merged_from": [],
                       "reason": "not confirmed as a duplicate", "source": "singleton"})

    seen = [x for g in groups for x in g["members"]]
    if len(seen) != len(set(seen)) or set(seen) != valid:
        raise RuntimeError("merge partition is not exact: every candidate must occur once")
    manifest = {"version": 1, "pre_count": len(valid), "post_count": len(groups),
                "groups": sorted(groups, key=lambda g: g["representative"]),
                "by_member": {x: g["representative"] for g in groups for x in g["members"]}}
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "failures.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in failures), encoding="utf-8")
    (out / "groups.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in manifest["groups"]), encoding="utf-8")
    print(f"merge: {len(valid)} -> {len(groups)}; confirmed groups "
          f"{sum(len(g['members']) > 1 for g in groups)}; failures {len(failures)}")


if __name__ == "__main__":
    main()
