#!/usr/bin/env python3
import hashlib
import json
import pathlib
import re
import sys

USAGE = "usage: rfc_xdr.py RFC.txt OUT.x [--skip NAME,NAME]"

START = re.compile(r"^(struct|union|enum|typedef|const|program)\b")
PAGE = re.compile(r"^\x0c")
FOOTER = re.compile(r"^\s*\S.*\[Page \d+\]\s*$")
HEADER = re.compile(r"^RFC \d+\s")

SHAPES = (
    re.compile(r"^struct\s+\w+\s*\{[\s\S]*\}\s*;\s*$"),
    re.compile(r"^union\s+\w+\s+switch\s*\([^)]*\)\s*\{[\s\S]*\}\s*;\s*$"),
    re.compile(r"^enum\s+\w+\s*\{[\s\S]*\}\s*;\s*$"),
    re.compile(r"^program\s+\w+\s*\{[\s\S]*\}\s*=\s*[\w]+\s*;\s*$"),
    re.compile(r"^typedef\s+[^;{}]+;\s*(?:/\*[\s\S]*?\*/)?\s*$"),
    re.compile(r"^const\s+\w+\s*=\s*[^;{}]+;\s*(?:/\*[\s\S]*?\*/)?\s*$"),
)


def shaped(block):
    t = "\n".join(block).strip()
    return any(r.match(t) for r in SHAPES)


NORMALIZE = (
    (re.compile(r"\btypedef\s+struct\s+(\w+)\s*\*"), r"typedef \1 *",
     "typedef struct X *Y -> typedef X *Y (RFC 4506 optional-data; the 'struct' keyword "
     "as a type specifier is a C idiom, not XDR)"),
    (re.compile(r"\bunsigned(?!\s+(?:int|hyper|long|short)\b)(\s+)([A-Za-z_]\w*)"),
     r"unsigned int\1\2",
     "bare 'unsigned' -> 'unsigned int' (RFC 4506 s4.2)"),
)


def normalize(text):
    applied = []
    for rx, rep, why in NORMALIZE:
        text, n = rx.subn(rep, text)
        if n:
            applied.append({"count": n, "rule": why})
    return text, applied


def clean_lines(text):
    out = []
    for ln in text.splitlines():
        if PAGE.match(ln) or FOOTER.match(ln) or HEADER.match(ln):
            continue
        out.append(ln)
    return out


def dedent(block):
    body = [ln for ln in block if ln.strip()]
    if not body:
        return block
    pad = min(len(ln) - len(ln.lstrip()) for ln in body)
    return [ln[pad:] if len(ln) >= pad else ln for ln in block]


def extract(text):
    lines = clean_lines(text)
    blocks, i = [], 0
    while i < len(lines):
        s = lines[i].strip()
        if not START.match(s):
            i += 1
            continue
        buf, depth, j = [], 0, i
        while j < len(lines):
            ln = lines[j]
            buf.append(ln)
            depth += ln.count("{") - ln.count("}")
            if depth == 0 and ";" in ln:
                break
            if depth < 0:
                break
            j += 1
        if j < len(lines) and depth == 0:
            b = dedent(buf)
            if shaped(b):
                blocks.append(b)
                i = j + 1
                continue
        i += 1
    return blocks


def name_of(block):
    head = " ".join(block[:2])
    m = re.match(r"\s*(struct|union|enum|program)\s+([A-Za-z_][A-Za-z_0-9]*)", head)
    if m:
        return m.group(2)
    m = re.match(r"\s*const\s+([A-Za-z_][A-Za-z_0-9]*)", head)
    if m:
        return m.group(1)
    m = re.search(r"([A-Za-z_][A-Za-z_0-9]*)\s*(<[^>]*>|\[[^\]]*\])?\s*;", " ".join(block))
    return m.group(1) if m else None


def main(argv):
    if len(argv) < 3:
        sys.exit(USAGE)
    src, dst = pathlib.Path(argv[1]), pathlib.Path(argv[2])
    skip = set()
    if "--skip" in argv:
        skip = set(argv[argv.index("--skip") + 1].split(","))
    raw = src.read_bytes()
    blocks = extract(raw.decode("utf-8", "replace"))
    kept, dropped = [], []
    seen = set()
    for b in blocks:
        n = name_of(b)
        if n in skip:
            dropped.append((n, "skip"))
            continue
        if n in seen:
            dropped.append((n, "duplicate"))
            continue
        seen.add(n)
        kept.append(b)
    out = "\n".join("\n".join(b) for b in kept) + "\n"
    out, applied = normalize(out)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(out)
    prov = {
        "source_file": src.name,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_lines": raw.decode("utf-8", "replace").count("\n") + 1,
        "method": "brace-balanced blocks starting at struct|union|enum|typedef|const|program, "
                  "page breaks and RFC headers/footers removed, dedented",
        "blocks_kept": len(kept),
        "blocks_dropped": [{"name": n, "why": w} for n, w in dropped],
        "skipped_by_request": sorted(skip),
        "normalizations": applied,
        "out_sha256": hashlib.sha256(out.encode()).hexdigest(),
        "out_lines": out.count("\n"),
    }
    (dst.parent / (dst.stem + ".extract.json")).write_text(
        json.dumps(prov, ensure_ascii=False, indent=1) + "\n")
    print(f"-> {dst}  ({len(kept)} blocks, {out.count(chr(10))} lines)")
    if dropped:
        print(f"  dropped {len(dropped)}: {[n for n, _ in dropped][:10]}")
    print(f"  → {dst.parent / (dst.stem + '.extract.json')}")


if __name__ == "__main__":
    main(sys.argv)
