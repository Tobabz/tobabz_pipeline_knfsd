#!/usr/bin/env python3
"""Assembler - writes the prompts and assembles the bundles.





The one source for the scope definition is S0's `scope.json` (README). It is not repeated here.

Subcommands:
  files                    the list of files to sweep (TSV: path, lines, functions)
  triage-prompts OUT       writes the stage-1 prompt for each file

`files` and `triage-prompts` take a selector for **what to sweep**. Besides a path prefix
(`--only`), they also select on the values of the S0 map - `--bypass` (files with a bypass
row), `--gate G0` (files an unauthenticated peer reaches), `--e3 confirmed`. The README's
target is a single `--bypass`.

  build TRIAGE OUT         reads the triage outputs and writes the bundles and stage-2 prompts
  stats TRIAGE             statistics of the triage output (bundles per file and so on)



"""
import argparse
import collections
import datetime
import hashlib
import json
import os
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cfuncs
import priority
import provenance
import triage_template

HERE = pathlib.Path(__file__).resolve().parent
S1 = HERE.parent
ROOT = S1.parent
PREP = ROOT / "0_Pipeline_Preparation"
sys.path.insert(0, str(ROOT / "bin"))
import round_meta
SRC = PREP / (os.environ.get("KERNEL_SRC") or "work/src/linux-7.4-rc4")
sys.path.insert(0, str(PREP / "bin"))
import scopelib

SPLIT_LINES = 2500
REFUTED_CLAIMS_LIMIT = 6000


def outputs(d):
    return [p for p in sorted(pathlib.Path(d).glob("*.json")) if p.name != "run.json"]




class Index:
    def __init__(self):
        d = scopelib.load(PREP)
        self.dirs = tuple(d["dirs"])
        self.files = tuple(d["files"])
        self.excl = tuple(d.get("exclude_dirs") or ())

        self.surface = [json.loads(l) for l in (PREP / "surface.jsonl").open()]
        self.by_fn = {(r["file"], r["fn"]): r for r in self.surface}
        self.by_file = collections.defaultdict(list)
        for r in self.surface:
            self.by_file[r["file"]].append(r)

        self.edges = collections.defaultdict(list)
        for l in (PREP / "evidence/edges.jsonl").open():
            e = json.loads(l)
            self.edges[e["caller_file"]].append(e)

        self.dep_rx = re.compile(
            r"^include/(?:linux/(?:sunrpc/|lockd/|nfs)|uapi/linux/(?:nfs|lockd|sunrpc))"
        )

        self.contracts = {}
        for group, items in json.loads((HERE / "contracts.json").read_text()).items():
            if group.startswith("_"):
                continue
            for k, v in items.items():
                self.contracts[k] = (group, v)
        self._contract_rx = re.compile(
            r"\b(" + "|".join(map(re.escape, sorted(self.contracts, key=len, reverse=True))) + r")\s*\("
        )

        self._fnrange = {}
        self._text = {}

    def in_scope(self, rel):
        return scopelib.ok(PREP, rel)

    def is_dep(self, rel):
        return self.in_scope(rel) or bool(self.dep_rx.match(rel))

    def lines(self, rel):
        if rel not in self._text:
            p = SRC / rel
            self._text[rel] = (
                p.read_text(errors="replace").split("\n") if p.exists() else []
            )
        return self._text[rel]

    def nlines(self, rel):
        L = self.lines(rel)
        return len(L) - 1 if L and L[-1] == "" else len(L)

    def fnranges(self, rel):
        if rel not in self._fnrange:
            self._fnrange[rel] = cfuncs.scan("\n".join(self.lines(rel)))
        return self._fnrange[rel]

    def all_scope_files(self):
        out = [r["file"] for r in self.surface if r.get("file")]
        out += list(scopelib.matched_files(PREP, SRC))
        return [f for f in dict.fromkeys(out) if (SRC / f).is_file()]

    def scope_files(self):
        return [f for f in self.all_scope_files() if self.fnranges(f)]




def _flags(row):
    t = set(row.get("tags") or [])
    out = []
    for tag, name in (
        ("unpriv-ok", "unpriv_ok"),
        ("via-generic", "via_generic"),
        ("async", "async"),
        ("background", "background"),
        ("both", "both"),
        ("boundary", "boundary"),
        ("backchannel", "backchannel"),
        ("local-procfs", "local_procfs"),
        ("profile-dep", "profile_dep"),
        ("not-in-db", "not_in_db"),
    ):
        if tag in t:
            out.append(name)
    return out


def fact_line(row, wide=False):
    f = [f"{row['fn']}  {row['line'][0]}-{row['line'][1]}"]
    f.append(f"gate={row['gate'] or '?'}")
    if row.get("bypass"):
        f.append(f"bypass={row['bypass']}")
    if row.get("phase"):
        f.append(f"phase={row['phase']}")
    if row.get("stage"):
        f.append(f"stage={row['stage']}")
    elif row.get("stage_hint"):
        f.append(f"stage_hint={row['stage_hint']}")
    f.append(f"e3={row['e3']}")
    cov = row.get("cov") or [None, None]
    f.append("cov=[%s,%s]" % tuple("-" if v is None else v for v in cov[:2]))
    f.append(f"reach={row['reach']}")
    if row.get("probe_id"):
        p = row["probe_id"]
        f.append("probes=" + ",".join(p[:4]) + (f"+{len(p)-4}" if len(p) > 4 else ""))
    fl = _flags(row)
    if fl:
        f.append("flags=" + ",".join(fl))
    if wide:
        if row.get("prog"):
            f.append("prog=" + ",".join(row["prog"][:6]))
        if row.get("ops"):
            o = row["ops"]
            f.append("ops=" + ",".join(o[:6]) + (f"+{len(o)-6}" if len(o) > 6 else ""))
        if row.get("min_depth") is not None:
            f.append(f"depth={row['min_depth']}")
        if row.get("u"):
            f.append(f"u={row['u']}")
        if row.get("postgate_in"):
            f.append(f"postgate_sites={row['postgate_in']}")
    return "  ".join(f)


def facts_for(idx, rel, lo, hi, wide=False):
    rows = [
        r
        for r in idx.by_file.get(rel, [])
        if r["line"] and not (r["line"][1] < lo or r["line"][0] > hi)
    ]
    rows.sort(key=lambda r: r["line"][0])
    out = [fact_line(r, wide) for r in rows]
    named = {r["fn"] for r in rows}
    for name, a, b in idx.fnranges(rel):
        if lo <= a <= hi and name not in named:
            out.append(f"{name}  {a}-{b}  (not in the S0 map — no static reaching evidence)")
    return "\n".join(out) or "(no measured function in this range)"


def facts_for_ranges(idx, ranges):
    seen, out = set(), []
    for rel, lo, hi in ranges:
        for line in facts_for(idx, rel, lo, hi, wide=True).split("\n"):
            if line.startswith("(") or line in seen:
                continue
            seen.add(line)
            out.append(line)
    return "\n".join(out) or "(no measured function in these ranges)"




def numbered(idx, rel, lo, hi):
    L = idx.lines(rel)
    lo = max(1, lo)
    hi = min(idx.nlines(rel), hi)
    return "\n".join(f"{n:5d}| {L[n-1]}" for n in range(lo, hi + 1))


def snap(idx, rel, lo, hi):
    rs = idx.fnranges(rel)
    if not rs:
        return lo, hi, False
    lo2, hi2 = lo, hi
    for _, a, b in rs:
        if a <= lo <= b:
            lo2 = min(lo2, a)
        if a <= hi <= b:
            hi2 = max(hi2, b)
    return lo2, hi2, (lo2, hi2) != (lo, hi)


def merge(ranges):
    byfile = collections.defaultdict(list)
    for rel, lo, hi, why in ranges:
        byfile[rel].append((lo, hi, why))
    out = []
    for rel in byfile:
        cur = None
        for lo, hi, why in sorted(byfile[rel]):
            if cur and lo <= cur[1] + 1:
                whys = cur[2] + ([why] if why and why not in cur[2] else [])
                cur = (cur[0], max(cur[1], hi), whys)
            else:
                if cur:
                    out.append((rel, cur[0], cur[1], "; ".join(cur[2])))
                cur = (lo, hi, [why] if why else [])
        if cur:
            out.append((rel, cur[0], cur[1], "; ".join(cur[2])))
    return out


def deps_for(idx, ranges):
    seen = {}
    for rel, lo, hi in ranges:
        for e in idx.edges.get(rel, []):
            sl = e.get("site_line")
            if sl is None or not (lo <= sl <= hi):
                continue
            cf, cn = e["callee_file"], e["callee"]
            if not idx.is_dep(cf):
                continue
            key = (cf, cn)
            row = idx.by_fn.get(key)
            rs = [r for r in idx.fnranges(cf) if r[0] == cn]
            if rs:
                ca, cb = rs[0][1], rs[0][2]
            else:
                ln = (row or {}).get("line")
                ca, cb = ((ln[0], ln[-1]) if isinstance(ln, list) and ln
                          else (ln, ln) if isinstance(ln, int) else (None, None))
            if ca is not None and any(a <= ca and cb <= b
                                      for r2, a, b in ranges if r2 == cf):
                continue
            if key in seen:
                seen[key]["sites"].add(f"{rel}:{sl}")
                continue
            sig = ""
            if rs:
                _, a, b = rs[0]
                L = idx.lines(cf)
                head = []
                for n in range(a, min(b, a + 6) + 1):
                    head.append(L[n - 1].rstrip())
                    if "{" in L[n - 1]:
                        break
                sig = " ".join(x.strip() for x in head).rstrip("{ ").strip()
            seen[key] = {
                "callee": cn,
                "file": cf,
                "line": (rs[0][1], rs[0][2]) if rs else (row["line"] if row else None),
                "sig": sig,
                "kind": e["kind"],
                "via": e.get("via"),
                "gate": (row or {}).get("gate"),
                "sites": {f"{rel}:{sl}"},
            }
    out = []
    for d in sorted(seen.values(), key=lambda x: (x["file"], x["callee"])):
        loc = f"{d['file']}:{d['line'][0]}-{d['line'][1]}" if d["line"] else d["file"]
        bits = [d["sig"] or d["callee"] + "(...)", f"  @ {loc}"]
        tail = [f"called at {','.join(sorted(d['sites'])[:3])}", f"kind={d['kind']}"]
        if d["via"]:
            tail.append(f"via={d['via']}")
        if d["gate"]:
            tail.append(f"gate={d['gate']}")
        out.append("".join(bits) + "  [" + ", ".join(tail) + "]")
    return "\n".join(out) or "(no subsystem callee)"


def contracts_for(idx, text):
    hits = sorted({m.group(1) for m in idx._contract_rx.finditer(text)})
    by = collections.defaultdict(list)
    for h in hits:
        g, c = idx.contracts[h]
        by[g].append(f"  {h}  —  {c}")
    out = []
    for g in sorted(by):
        out.append(f"[{g}]")
        out += sorted(by[g])
    return "\n".join(out) or "(no generic kernel function used)"


_STRUCT_RX = {}


def structs_for(idx, names, ranges):
    want = list(dict.fromkeys(n.replace("struct ", "").strip() for n in names if n))
    out, asked = [], []
    for name in want:
        if not re.fullmatch(r"\w+", name):
            asked.append(name)
            continue
        rx = _STRUCT_RX.setdefault(
            name, re.compile(rf"^\s*(?:typedef\s+)?struct\s+{re.escape(name)}\s*\{{", re.M)
        )
        found = False
        cands = list(dict.fromkeys([r for r, _, _ in ranges]))
        for rel, _, _ in ranges:
            d = str(pathlib.PurePosixPath(rel).parent)
            cands += [
                str(f.relative_to(SRC))
                for f in sorted((SRC / d).glob("*.h"))
            ]
        for rel in dict.fromkeys(cands):
            L = idx.lines(rel)
            m = rx.search("\n".join(L))
            if not m:
                continue
            a = "\n".join(L).count("\n", 0, m.start()) + 1
            end = None
            for k in range(a, min(len(L), a + 400)):
                if L[k].startswith("};"):
                    end = k + 1
                    break
            if end:
                out.append(f"/* {rel}:{a}-{end} */\n" + "\n".join(L[a - 1 : end]))
                found = True
                break
        if found:
            continue
        hit = None
        for rel in dict.fromkeys([r for r, _, _ in ranges] + list(idx.by_file)):
            for fn, a, b in idx.fnranges(rel):
                if fn == name:
                    hit = (rel, a, b)
                    break
            if hit:
                break
        if hit:
            rel, a, b = hit
            L = idx.lines(rel)
            head = []
            for n2 in range(a, min(b, a + 6) + 1):
                head.append(L[n2 - 1].rstrip())
                if "{" in L[n2 - 1]:
                    break
            sig = " ".join(x.strip() for x in head).rstrip("{ ").strip()
            out.append(f"/* {name} is a function, not a struct */\n{sig};  /* {rel}:{a}-{b} */")
        else:
            out.append(f"/* {name} — definition not found. Fetch it with the lookup tool */")
    if asked:
        out.append(
            "/* Also requested by the previous stage (not mechanically resolvable —\n"
            " * fetch these with the lookup tool):\n"
            + "\n".join(f" *   {a}" for a in asked)
            + "\n */"
        )
    return "\n\n".join(out) or "(nothing requested)"




def render(tpl, vals):

    def section(m):
        key, body = m.group(1), m.group(2)
        items = vals.get(key) or []
        return "".join(render(body, {**vals, **it}) for it in items)

    out = re.sub(r"\{\{#(\w+)\}\}(.*?)\{\{/\1\}\}", section, tpl, flags=re.S)
    return re.sub(
        r"\{\{(\w+)\}\}", lambda m: str(vals.get(m.group(1), "")), out
    )


def tpl(name):
    return (S1 / "prompts" / f"{name}.md").read_text()




def recheck_rows(args):
    p = getattr(args, "recheck", "") or ""
    out = {}
    if not p or not pathlib.Path(p).is_file():
        return out
    for line in pathlib.Path(p).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        f = r.get("file")
        if f:
            out.setdefault(f, []).append(r)
    return out


def _band(n):
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "the count is unknown"
    if n <= 1:
        return "1"
    if n < 10:
        return "2-9"
    if n < 100:
        return "10-99"
    return "100 or more"


def recheck_facts(rows):
    if not rows:
        return ""
    _rel = [r for r in rows if r.get("kind") == "relocate"]
    rows = [r for r in rows if r.get("kind") != "relocate"]
    _pre = []
    if _rel:
        _pre = ["", "## candidates whose location has to be written again", "",
                "the candidates below have a **location outside the S0 scope while their quotes are inside** it. If the",
                "defect is the fault of an in-scope caller (calling an out-of-scope function with a wrong argument),",
                "that caller is the place. Decide from evidence - if there is none, write 'none'.", ""]
        for r in _rel:
            _pre.append(f"- **{r.get('cand_id')}** - location now "
                        f"`{(r.get('location_now') or {}).get('file')}:"
                        f"{(r.get('location_now') or {}).get('line')}` · in-scope quote "
                        + " · ".join(f"`{x}`" for x in (r.get("refs") or [])[:4]))
        _pre.append("")
    if not rows:
        return "\n".join(_pre)
    L = _pre + ["", "## in-scope reports our traffic woke (what S4 collected)",
         "", "these reports were **masked by the background but are inside the S0 scope** - they are not yet",
         "attached to any candidate. Look for a defect in the same place through this lens, and write it down",
         "if it becomes a candidate. If there is no evidence, do not invent one (write 'none').", ""]
    for r in rows[:12]:
        L.append(f"- `{str(r.get('signature'))[:120]}` - head function "
                 f"`{r.get('head_fn')}` · reports {_band(r.get('count'))} · "
                 f"pairs {_band(r.get('pair_count'))} · lens {r.get('lens')} · "
                 f"basis {r.get('basis')}")
        if r.get("frames"):
            L.append(f"  stack: {' -> '.join(str(x) for x in (r.get('frames') or [])[:6])}")
    return "\n".join(L) + "\n"


def _sel(idx, args):
    fs = idx.scope_files()
    _rk = [f for f in recheck_rows(args) if f in set(fs)]
    only = getattr(args, "only", "") or ""
    if only:
        pre = tuple(x.strip() for x in only.split(",") if x.strip())
        fs = [r for r in fs if r.startswith(pre)]

    preds = []
    gate = getattr(args, "gate", "") or ""
    if gate:
        want = {x.strip() for x in gate.split(",") if x.strip()}
        preds.append(lambda r: r.get("gate") in want)
    if getattr(args, "bypass", False):
        preds.append(lambda r: bool(r.get("bypass")))
    e3 = getattr(args, "e3", "") or ""
    if e3:
        want3 = {x.strip() for x in e3.split(",") if x.strip()}
        preds.append(lambda r: r.get("e3") in want3)
    if preds:
        hit = {
            r["file"] for r in idx.surface if all(p(r) for p in preds)
        }
        fs = [r for r in fs if r in hit]
    if _rk:
        fs = sorted(set(fs) | set(_rk))
    return fs


def _sel_desc(args):
    d = {}
    for k in ("only", "gate", "e3"):
        v = getattr(args, k, "") or ""
        if v:
            d[k] = v
    if getattr(args, "bypass", False):
        d["bypass"] = True
    return d


def _add_sel(p):
    p.add_argument("--only", default="", help="a comma-separated list of path prefixes")
    p.add_argument("--gate", default="",
                   help="select on the S0 gate (G0,G1,G2 - commas allowed)")
    p.add_argument("--bypass", action="store_true",
                   help="only files that have a bypass row (`null_proc`/`lockd_is_callback`)")
    p.add_argument("--e3", default="",
                   help="select on whether execution was confirmed (confirmed/unconfirmed/background)")
    p.add_argument("--recheck", default="",
                   help=" recheck_bundles.jsonl - adds those files to the "
                        "list and writes their reports into the S0 fact lines")


def cmd_files(idx, args):
    sel = _sel(idx, args)
    for rel in sel:
        print(f"{rel}\t{idx.nlines(rel)}\t{len(idx.fnranges(rel))}")
    if not sel:
        print("no file matches the selection", file=sys.stderr)
        return 1


def _chunks(idx, rel):
    L = idx.lines(rel)
    rs = idx.fnranges(rel)
    if len(L) <= SPLIT_LINES or not rs:
        return [(1, len(L))]
    out, lo = [], 1
    for _, a, b in rs:
        if b - lo + 1 >= SPLIT_LINES:
            out.append((lo, b))
            lo = b + 1
    if lo <= len(L):
        if out and len(L) - lo < 400:
            out[-1] = (out[-1][0], len(L))
        else:
            out.append((lo, len(L)))
    return out


def facts_hash(idx, rel, rk=None):
    import hashlib
    try:
        t = facts_for(idx, rel, 1, idx.nlines(rel)) + recheck_facts(rk or [])
    except Exception:
        return None
    return "sha256:" + hashlib.sha256(str(t).encode()).hexdigest()[:16]


def cmd_stale(idx, args):
    p = pathlib.Path(args.prompts) / "facts_hash.json"
    was = {}
    if p.is_file():
        try:
            was = json.loads(p.read_text()).get("files") or {}
        except ValueError:
            was = {}
    sel = _sel(idx, args)
    rk = recheck_rows(args)
    n_same = 0
    for rel in sel:
        now = facts_hash(idx, rel, rk.get(rel))
        if was.get(rel) and now and was[rel] == now:
            n_same += 1
            continue
        print(rel)
    print(f"# {len(sel)} files - facts unchanged {n_same} · to run again {len(sel) - n_same}",
          file=sys.stderr)


def _function_at(idx, rel, line):
    for row in idx.by_file.get(rel, []):
        bounds = row.get("line") or []
        if len(bounds) == 2 and bounds[0] <= line <= bounds[1]:
            return row.get("fn"), bounds
    return None, None


def _short_text(value, limit=200):
    return " ".join(str(value or "").split())[:limit]


def _lens_reason(value, classes, limit=200):
    text = str(value or "")
    marks = list(re.finditer(r"(?:^|;\s*)(memory|lifetime|concurrency):\s*", text))
    by_lens = {}
    for i, mark in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        by_lens[mark.group(1)] = text[mark.end():end].strip(" ;")
    chosen = [f"{name}: {by_lens[name]}" for name in classes if by_lens.get(name)]
    return _short_text("; ".join(chosen) if chosen else text, limit)


def _refuted_claim_rows(idx, round_dir, rel, lo, hi, agents):
    rd = pathlib.Path(round_dir).resolve()
    if not (rd / "round.json").is_file():
        return []
    state = json.loads((rd / "round.json").read_text())
    rows = []
    for previous in reversed(round_meta.series_rounds(rd, state, agents)):
        conclusions = previous / "meta/conclusions.jsonl"
        bundles_path = previous / "1_llm/bundles/bundles.jsonl"
        if not conclusions.is_file() or not bundles_path.is_file():
            continue
        bundles = {row["bundle_id"]: row for row in
                   (json.loads(line) for line in bundles_path.read_text().splitlines()
                    if line.strip())}
        number = json.loads((previous / "round.json").read_text()).get("round")
        for conclusion in (json.loads(line) for line in conclusions.read_text().splitlines()
                           if line.strip()):
            if (conclusion.get("conclusion") != "lens_refuted"
                    or conclusion.get("source_file") != rel):
                continue
            bundle = bundles.get(conclusion.get("bundle_id")) or {}
            anchor = bundle.get("anchor") or {}
            function, bounds = _function_at(idx, rel, int(anchor.get("line") or 0))
            if not function or not bounds or bounds[1] < lo or bounds[0] > hi:
                continue
            classes = [name for name in conclusion.get("suspect_class") or []
                       if name in round_meta.CLASSES]
            rows.append({
                "hypothesis_id": conclusion.get("hypothesis_id"),
                "round": number,
                "function": function,
                "lenses": classes,
                "hypothesis": _short_text(conclusion.get("hypothesis")),
                "refuted_reason": _lens_reason(conclusion.get("reason"), classes),
            })
    return rows


def _refuted_claims_section(rows, limit=REFUTED_CLAIMS_LIMIT):
    if not rows:
        return "", 0, 0
    heading = (
        "\n\n## Previously refuted claims for this file and function range\n\n"
        "To repeat a claim in this list, give new code evidence (path, line, and "
        "condition) not addressed by the refutation, and identify the ID and explain "
        "what is different.\n\n```jsonl\n"
    )

    def render(chosen):
        omitted = len(rows) - len(chosen)
        body = "\n".join(json.dumps(row, ensure_ascii=False, sort_keys=True)
                           for row in chosen)
        tail = "\n```\n"
        if omitted:
            tail += f"{omitted} older refuted claim(s) omitted by the 6000-character cap.\n"
        return heading + body + tail

    chosen = list(rows)
    while chosen and len(render(chosen)) > limit:
        chosen.pop()
    text = render(chosen)
    if len(text) > limit:
        return "", 0, len(rows)
    return text, len(chosen), len(rows) - len(chosen)


def cmd_triage_prompts(idx, args):
    _rk_rows = recheck_rows(args)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    template_dir = pathlib.Path(
        args.template_dir or os.environ.get("S1_TEMPLATE_DIR") or out.parent / "template"
    )
    tm = triage_template.prepare(template_dir)
    round_dir = out.parents[1] if out.parent.name == "1_llm" else None
    active_agents = tuple(x for x in os.environ.get(
        "AGENTS", "memory lifetime concurrency").split() if x)
    n = 0
    man = []
    sel = _sel(idx, args)
    if not sel:
        print("no file matches the selection", file=sys.stderr)
        return 1
    for rel in sel:
        t, fragment_ids, _ = triage_template.prompt_for_file(template_dir, rel)
        L = idx.lines(rel)
        ch = _chunks(idx, rel)
        for k, (lo, hi) in enumerate(ch, 1):
            note = (
                ""
                if len(ch) == 1
                else f" — chunk {k}/{len(ch)}, split at function boundaries"
            )
            txt = render(
                t,
                {
                    "path": rel,
                    "first": lo,
                    "last": hi,
                    "total": idx.nlines(rel),
                    "partial_note": note,
                    "numbered_source": numbered(idx, rel, lo, hi),
                    "facts": facts_for(idx, rel, lo, hi)
                    + recheck_facts(_rk_rows.get(rel) or []),
                },
            )
            refuted_rows = (_refuted_claim_rows(
                idx, round_dir, rel, lo, hi, active_agents)
                if round_dir and (round_dir / "round.json").is_file() else [])
            refuted_text, refuted_count, refuted_omitted = _refuted_claims_section(
                refuted_rows)
            txt += refuted_text
            name = rel.replace("/", "__") + (f".p{k}" if len(ch) > 1 else "") + ".md"
            (out / name).write_text(txt)
            man.append(
                {"prompt": name, "file": rel, "range": [lo, hi], "bytes": len(txt),
                 "refuted_claims": refuted_count,
                 "refuted_claims_chars": len(refuted_text),
                 "refuted_claims_omitted": refuted_omitted,
                 "template_version": tm["template_version"],
                 "template_hash": tm["template_hash"],
                 "agents_hash": tm["agents_hash"],
                 "slot_ids": tm["slot_ids"],
                 "fragment_ids": fragment_ids}
            )
            n += 1
    (out / "manifest.jsonl").write_text(
        "".join(json.dumps(m, ensure_ascii=False) + "\n" for m in man)
    )
    (out / "facts_hash.json").write_text(json.dumps({
        "_why": "the sha256 of the `facts_for` output for each file. `bundle.py stale` "
                "compares this value with the current one and returns **only the files that changed**.",
        "map_version": provenance.map_version(),
        "files": {rel: facts_hash(idx, rel, _rk_rows.get(rel)) for rel in sel},
    }, ensure_ascii=False, indent=1) + "\n")
    tot = sum(m["bytes"] for m in man)
    d = provenance.stamp(out, "triage-prompts", args.label,
                         select=_sel_desc(args) or None, prompts=n, bytes=tot,
                         template_version=tm["template_version"],
                         template_hash=tm["template_hash"],
                         template_agents_hash=tm["agents_hash"],
                         template_slot_ids=tm["slot_ids"],
                         template_fragments={m["prompt"]: m["fragment_ids"] for m in man},
                         template_usage={m["prompt"]: {
                             "template_version": m["template_version"],
                             "template_hash": m["template_hash"],
                             "agents_hash": m["agents_hash"],
                             "slot_ids": m["slot_ids"],
                             "fragment_ids": m["fragment_ids"],
                         } for m in man})
    print(f"selected {len(sel)} files ({_sel_desc(args) or 'all'}), "
          f"{sum(idx.nlines(r) for r in sel):,} lines")
    print(f"{n} prompts, {tot/1e6:.1f}MB in total, median {sorted(m['bytes'] for m in man)[n//2]/1000:.0f}KB")
    print(f"label={d['label']}  builder={d['builder']}  map={d['map_version']}")
    print(f"→ {out}")


def cmd_build(idx, args):
    tdir, out = pathlib.Path(args.triage), pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    t = tpl("hunt")
    bundles, snapped, merged, nb = [], 0, 0, 0
    for f in outputs(tdir):
        try:
            d = json.loads(f.read_text())
        except json.JSONDecodeError as e:
            print(f"  [skipped] {f.name}: not JSON ({e})", file=sys.stderr)
            continue
        for b in d.get("bundles") or []:
            nb += 1
            bid = f"b{nb:05d}"
            raw = []
            for r in b.get("ranges") or []:
                rel = r.get("file") or d.get("file")
                ln = r.get("line") or [1, 1]
                lo, hi, did = snap(idx, rel, ln[0], ln[1])
                snapped += did
                raw.append((rel, lo, hi, r.get("why", "")))
            rngs4 = merge(raw)
            if not rngs4:
                continue
            merged += len(raw) - len(rngs4)
            rngs = [(r, a, bb) for r, a, bb, _ in rngs4]
            body = "\n".join(numbered(idx, r, a, bb) for r, a, bb in rngs)
            rec = {
                "bundle_id": bid,
                "src_prompt": f.stem + ".md",
                "src_file": d.get("file"),
                "hypothesis": b.get("hypothesis", ""),
                "suspect_class": b.get("suspect_class") or [],
                "anchor": b.get("anchor"),
                "ranges": [
                    {"file": r, "line": [a, bb], "why": why} for r, a, bb, why in rngs4
                ],
                "also_need": b.get("also_need") or [],
                "lines": sum(bb - a + 1 for _, a, bb in rngs),
            }
            bundles.append(rec)
            txt = render(
                t,
                {
                    "bundle_id": bid,
                    "hypothesis": rec["hypothesis"],
                    "suspect_class": ", ".join(rec["suspect_class"]) or "(none)",
                    "ranges": [
                        {
                            "file": r,
                            "first": a,
                            "last": bb,
                            "why": why,
                            "numbered_source": numbered(idx, r, a, bb),
                        }
                        for r, a, bb, why in rngs4
                    ],
                    "deps": deps_for(idx, rngs),
                    "contracts": contracts_for(idx, body),
                    "structs": structs_for(idx, rec["also_need"], rngs),
                    "facts": facts_for_ranges(idx, rngs),
                },
            )
            (out / f"{bid}.md").write_text(txt)
    (out / "bundles.jsonl").write_text(
        "".join(json.dumps(b, ensure_ascii=False) + "\n" for b in bundles)
    )
    ranked = priority.write_rank(out / "priority.jsonl", bundles, idx.surface)
    if bundles:
        ln = sorted(b["lines"] for b in bundles)
        by = collections.Counter(b["src_file"] for b in bundles)
        print(f"{len(bundles)} bundles, {len(by)} files -> {len(bundles)/len(by):.1f} per file on average")
        print(f"  lines  median {ln[len(ln)//2]}  min {ln[0]}  max {ln[-1]}")
        print(f"  ranges snapped to a boundary {snapped}, overlapping ranges merged {merged}")
        print(f"  priority order {', '.join(r['bundle_id'] for r in ranked[:8])}"
              + (" ..." if len(ranked) > 8 else ""))
    src = provenance.read(args.triage)
    label = args.label
    if src and src.get("label") != "production" and label == "production":
        print(f"  [label drop] the input is label={src.get('label')!r}, so the bundle stays experiment too")
        label = "experiment"
    d = provenance.stamp(out, "bundles", label,
                         triage_run=str(args.triage), bundles=len(bundles),
                         snapped=snapped, merged=merged,
                         triage_builder=(src or {}).get("builder"))
    print(f"label={d['label']}  builder={d['builder']}  map={d['map_version']}")
    print(f"→ {out}")


def cmd_stats(idx, args):
    tdir = pathlib.Path(args.triage)
    per, cls, nr = [], collections.Counter(), []
    for f in outputs(tdir):
        try:
            d = json.loads(f.read_text())
        except json.JSONDecodeError:
            continue
        bs = d.get("bundles") or []
        per.append((d.get("file", f.name), len(bs)))
        for b in bs:
            for c in b.get("suspect_class") or ["(none)"]:
                cls[c] += 1
            nr.append(len(b.get("ranges") or []))
    if not per:
        print("there is no triage output")
        return
    n = sum(c for _, c in per)
    print(f"{len(per)} files, {n} bundles -> {n/len(per):.1f} per file on average")
    cc = sorted(c for _, c in per)
    print(f"  bundles per file  median {cc[len(cc)//2]}  min {cc[0]}  max {cc[-1]}")
    print(f"  ranges per bundle  mean {sum(nr)/len(nr):.1f}")
    print(f"  suspect class  {dict(cls.most_common())}")
    print(f"  **xhigh calls = {n} bundles x 3 agents = {n*3}**")
    for rel, c in sorted(per, key=lambda x: -x[1])[:8]:
        print(f"    {c:3d}  {rel}")


def _now():
    return datetime.datetime.now().astimezone().isoformat()


def _sha(p):
    return "sha256:" + hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


_BID = re.compile(r"\bb\d{5}\b")


def _sha_nobid(p):
    t = _BID.sub("bNNNNN", pathlib.Path(p).read_text(encoding="utf-8"))
    return "sha256:" + hashlib.sha256(t.encode()).hexdigest()


def _builder_of(d):
    p = pathlib.Path(d) / "run.json"
    if not p.is_file():
        return ""
    try:
        return json.loads(p.read_text()).get("builder") or ""
    except ValueError:
        return ""


def _reuse_log(to, rows, what):
    p = pathlib.Path(to) / "reuse.jsonl"
    seen = set()
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    seen.add(json.loads(line).get("out"))
                except ValueError:
                    pass
    add = [r for r in rows if r.get("out") not in seen]
    with p.open("a", encoding="utf-8") as f:
        for r in add:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"  reuse.jsonl +{len(add)} rows (already {len(seen)}) - {what}")


def cmd_reuse(idx, args):
    pd, od = pathlib.Path(args.prompts), pathlib.Path(args.old_prompts)
    src, dst = pathlib.Path(args.src), pathlib.Path(args.to)
    dst.mkdir(parents=True, exist_ok=True)
    bad = set()
    if getattr(args, "exclude_dir", ""):
        for p in pathlib.Path(args.exclude_dir).glob("*.json"):
            bad.add(p.stem)
    ob = _builder_of(src)
    old_stamp = provenance.read(od) or {}
    new_stamp = provenance.read(pd) or {}

    def usage(stamp, prompt):
        return (stamp.get("template_usage") or {}).get(prompt) or {
            "template_version": stamp.get("template_version"),
            "template_hash": stamp.get("template_hash"),
            "agents_hash": stamp.get("template_agents_hash"),
            "slot_ids": stamp.get("template_slot_ids") or {},
            "fragment_ids": (stamp.get("template_fragments") or {}).get(prompt, []),
        }

    rows, n_copy, n_run, n_diff = [], 0, 0, 0
    for p in sorted(pd.glob("*.md")):
        name = p.stem
        o_out, n_out = src / f"{name}.json", dst / f"{name}.json"
        if name in bad:
            n_run += 1
            continue
        if not o_out.is_file():
            n_run += 1
            continue
        oldp = od / p.name
        if not oldp.is_file():
            n_run += 1
            continue
        s_old, s_new = _sha(oldp), _sha(p)
        u_old, u_new = usage(old_stamp, p.name), usage(new_stamp, p.name)
        if (s_old != s_new or not u_old.get("agents_hash")
                or u_old.get("agents_hash") != u_new.get("agents_hash")):
            n_diff += 1
            continue
        if not n_out.is_file():
            n_out.write_bytes(o_out.read_bytes())
        n_copy += 1
        rows.append({"out": n_out.name, "prompt": p.name,
                     "prompts_dir": str(pd),
                     "sha256_old": s_old, "sha256_new": s_new,
                     "source_dir": str(src), "old_builder": ob,
                     "template_used": u_old,
                     "template_current": u_new,
                     "at": _now(),
                     "why": "the prompt body bytes and assembled AGENTS.md hash are the same, "
                            "so the output is reused. "
                            "The template actually used and the current round template are both "
                            "recorded here; the old builder is kept because provenance is per file."})
    if rows:
        _reuse_log(dst, rows, "stage 1")
    print(f"reused {n_copy} · to run again {n_run} · prompt or AGENTS changed {n_diff}")
    return 0


def cmd_reuse_hunt(idx, args):
    nb, obd = pathlib.Path(args.bundles), pathlib.Path(args.old_bundles)
    src, dst = pathlib.Path(args.src), pathlib.Path(args.to)
    dst.mkdir(parents=True, exist_ok=True)
    old = {}
    for p in sorted(obd.glob("b*.md")):
        old.setdefault(_sha_nobid(p), p.stem)
    ob = _builder_of(src)
    rows, n_copy, n_run = [], 0, 0
    for p in sorted(nb.glob("b*.md")):
        s = _sha_nobid(p)
        oid = old.get(s)
        o_out = src / f"{oid}.json" if oid else None
        if not oid or not o_out.is_file():
            n_run += 1
            continue
        n_out = dst / f"{p.stem}.json"
        if not n_out.is_file():
            n_out.write_bytes(o_out.read_bytes())
        n_copy += 1
        rows.append({"out": n_out.name, "prompt": p.name,
                     "prompts_dir": str(nb),
                     "sha256_old": s, "sha256_new": s,
                     "bundle_old": oid, "bundle_new": p.stem,
                     "normalized": "bundle-id",
                     "source_dir": str(src), "old_builder": ob,
                     "at": _now(),
                     "why": "the bundle .md files are **the same to the character once the "
                            "numbers are taken out** - they were paired on content, not on the "
                            "number. The number is in the body, so hashing it as is never matches"})
    if rows:
        _reuse_log(dst, rows, "lens")
    print(f"lens reused {n_copy} · to run again {n_run}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("files")
    _add_sel(p)
    p = sub.add_parser("triage-prompts")
    p.add_argument("out")
    _add_sel(p)
    p.add_argument("--template-dir", default="",
                   help="the frozen round template (default: S1_TEMPLATE_DIR)")
    p.add_argument("--label", default="experiment", choices=["experiment", "production"],
                   help="the default is experiment. A real run has to be stated (provenance.py)")
    p = sub.add_parser("build")
    p.add_argument("triage")
    p.add_argument("out")
    p.add_argument("--label", default="experiment", choices=["experiment", "production"])
    p = sub.add_parser("stats")
    p.add_argument("triage")
    p = sub.add_parser("reuse")
    p.add_argument("--prompts", required=True, help="the new prompt directory")
    p.add_argument("--old-prompts", required=True, help="the old prompt directory")
    p.add_argument("--src", required=True, help="the old output directory")
    p.add_argument("--to", required=True, help="the new output directory")
    p.add_argument("--exclude-dir", default="",
                   help=" the output directory put aside as 'changed' (not for reuse)")
    p = sub.add_parser("reuse-hunt")
    p.add_argument("--bundles", required=True, help="the new bundle directory")
    p.add_argument("--old-bundles", required=True, help="the old bundle directory")
    p.add_argument("--src", required=True, help="the old lens output directory")
    p.add_argument("--to", required=True, help="the new lens output directory")
    p = sub.add_parser("stale")
    p.add_argument("prompts")
    _add_sel(p)
    args = ap.parse_args()
    idx = Index()
    sys.exit(
        {
            "files": cmd_files,
            "triage-prompts": cmd_triage_prompts,
            "build": cmd_build,
            "stats": cmd_stats,
            "stale": cmd_stale,
            "reuse": cmd_reuse,
            "reuse-hunt": cmd_reuse_hunt,
        }[args.cmd](idx, args)
        or 0
    )


if __name__ == "__main__":
    main()
