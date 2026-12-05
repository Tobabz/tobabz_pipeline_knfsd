#!/usr/bin/env python3


def nlm_only(programs):
    programs = {str(p or "").strip() for p in programs}
    return bool(programs) and all(p.startswith("nlm") for p in programs)


def card_limit(card, lockd_threads=1):
    if lockd_threads != 1 or ((card.get("location") or {}).get("class") != "concurrency"):
        return None
    c = card.get("concurrency") or {}
    entries = [str(c.get("entry_a") or ""), str(c.get("entry_b") or "")]
    if not all(entries):
        return None
    programs = []
    for text in entries:
        head = text.strip().lower().split(":", 1)[0].split(None, 1)[0]
        if not head.startswith("nlm"):
            return None
        programs.append(head)
    joined = " ".join(entries).lower()
    if "blocked" in joined or "granted" in joined or "callback" in joined:
        return None
    return {
        "kind": "concurrency_inexpressible",
        "why": (f"the two S1 entry requests are NLM-only {sorted(programs)}; lockd has one "
                "service thread, so ordinary request handling is serial (fs/lockd/svc.c:351). "
                "No blocking-lock callback-completion path was named."),
    }


def overlap_limit(label, members, at_of, all_steps, lockd_threads=1):
    if lockd_threads != 1:
        return None
    programs = {h.get("prog") or "" for _i, h in members}
    for i, _h in members:
        for _j, contend in at_of.get(i, []):
            programs.add(contend.get("prog") or "")
    if not nlm_only(programs):
        return None
    first = min(i for i, _h in members)
    blocking = [i for i, h in enumerate(all_steps[:first])
                if "BLOCKED" in str(h.get("expect_reply") or "")]
    if blocking:
        return {
            "note": (f"overlap {label!r}: NLM requests are serial in lockd, but "
                     f"steps{blocking} is a blocking lock, so callback completion on rpciod "
                     "can overlap (fs/lockd/svclock.c:937-945)"),
        }
    return {
        "kind": "concurrency_inexpressible",
        "why": (f"overlap {label!r}: all its members are NLM {sorted(programs)}; "
                "lockd has one service thread, so request handling is serial "
                "(fs/lockd/svc.c:351). This harness cannot express the race; use an "
                "nfsd contender or a blocking-lock callback-completion window."),
    }
