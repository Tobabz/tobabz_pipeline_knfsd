import os
import pathlib
import re

PREP = pathlib.Path(__file__).resolve().parent.parent.parent / "0_Pipeline_Preparation"
SRC = PREP / (os.environ.get("KERNEL_SRC") or "work/src/linux-7.4-rc4")

_T = {}

_PREFIX = re.compile(r"^\s*\d+\|\s?")

JOIN_WINDOW = 4

FIXED = []


def lines(rel):
    if rel not in _T:
        p = SRC / rel
        _T[rel] = p.read_text(errors="replace").split("\n") if p.exists() else None
    return _T[rel]


def strip_prefix(q):
    return _PREFIX.sub("", q or "")


def _norm(s):
    return re.sub(r"\s+", " ", s).strip()


def check_one(ev, near=3):
    rel, ln = ev.get("file"), ev.get("line")
    q = ev.get("quote")
    if not rel or ln is None or q is None:
        return "missing_field", f"one of file, line or quote is missing ({rel}:{ln})"
    L = lines(rel)
    if L is None:
        return "missing_file", f"{rel}: not a file in the tree"
    if not 1 <= ln <= len(L):
        return "out_of_range", f"{rel}:{ln}: the file has {len(L)} lines"

    got = strip_prefix(q)
    want = L[ln - 1]
    if got == want:
        return None, None

    if got.strip() == want.strip():
        return None, None

    gn = _norm(got)
    for start in range(max(1, ln - JOIN_WINDOW), min(len(L), ln + JOIN_WINDOW) + 1):
        for end in range(start, min(len(L), start + JOIN_WINDOW) + 1):
            if end == start:
                continue
            span = L[start - 1 : end]
            if sum(1 for x in span if x.strip()) < 2:
                continue
            if _norm(" ".join(span)) == gn:
                return (
                    "joined",
                    f"{rel}:{ln}: quoted lines {start}-{end} joined into one",
                )

    g = got.strip()
    if g:
        near_hits = [
            k
            for k in range(max(1, ln - near), min(len(L), ln + near) + 1)
            if k != ln and L[k - 1].strip() == g
        ]
        if near_hits:
            ev["line"] = near_hits[0]
            ev.setdefault("line_fixed_from", ln)
            FIXED.append(f"{rel}:{ln}→{near_hits[0]}")
            return None, None
        far = [k for k in range(1, len(L) + 1) if L[k - 1].strip() == g]
        if far:
            where = ", ".join(str(k) for k in far[:3])
            more = f" and {len(far)-3} more" if len(far) > 3 else ""
            return (
                "line_off",
                f"{rel}:{ln}: the content is at line {where}{more} (outside +-{near})",
            )

    return "hallucinated", f"{rel}:{ln}: not what is on that line - {got[:60]!r}"


def check(evidence, near=3):
    out = []
    for ev in evidence or []:
        k, why = check_one(ev, near)
        if k:
            out.append((k, why))
    return out


def check_msgs(evidence, near=3):
    return [f"[{k}] {why}" for k, why in check(evidence, near)]
