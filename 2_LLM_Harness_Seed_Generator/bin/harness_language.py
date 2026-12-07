#!/usr/bin/env python3
import argparse
import json
import pathlib


GSS_UNSUPPORTED = ("RPC_GSS_PROC_DATA", "RPC_GSS_PROC_DESTROY",
                   "RPC_GSS_SVC_INTEGRITY", "RPC_GSS_SVC_PRIVACY",
                   "DATA/INTEGRITY", "DATA/PRIVACY")


def missing(record):
    card = record.get("card") or {}
    out = []
    for step in card.get("request_sketch") or []:
        prog = "".join(c for c in str(step.get("program") or "").lower() if c.isalnum())
        proc = str(step.get("procedure") or "").upper().split(" (", 1)[0]
        if prog in ("nfscb", "nfs4cb") or proc.startswith("CB_"):
            out.append({"step": step.get("step"),
                        "feature": "server-to-client callback",
                        "detail": f"{step.get('program')}:{step.get('procedure')}",
                        "why": "the lab callback_listener capability is false"})
        fields = step.get("fields") or []
        values = " ".join(str(x.get("value") or "") for x in fields).upper()
        names = " ".join(str(x.get("field") or "") for x in fields).lower()
        request = str(step.get("request") or "").upper()
        proc = str(step.get("procedure") or "").upper()
        text = " ".join((values, request))
        gss = "RPC_AUTH_GSS" in text or "RPCSEC_GSS" in text or "rpc.gss" in names
        unsupported = next((token for token in GSS_UNSUPPORTED if token in text), None)
        if gss and unsupported and ("DESTROY" in unsupported or proc not in ("", "NULL")):
            out.append({
                "step": step.get("step"),
                "feature": "RPCSEC_GSS established-context request",
                "detail": unsupported,
                "why": ("the harness supports RPCSEC_GSS INIT on NULL only; "
                        "it cannot send per-request DATA/INTEGRITY/PRIVACY or DESTROY credentials"),
            })
    unique = []
    seen = set()
    for row in out:
        key = (row.get("feature"), row.get("detail"), row.get("why"))
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def find(path, cid):
    for line in pathlib.Path(path).read_text(errors="replace").splitlines():
        if line.strip():
            row = json.loads(line)
            if str(row.get("cand_id")) == cid:
                return row
    raise KeyError(cid)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("records")
    ap.add_argument("cid")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    rows = missing(find(a.records, a.cid))
    if a.json:
        print(json.dumps(rows, ensure_ascii=False))
    elif rows:
        print("; ".join(x["why"] + " (" + x["detail"] + ")" for x in rows))
    return 3 if rows else 0


if __name__ == "__main__":
    raise SystemExit(main())
