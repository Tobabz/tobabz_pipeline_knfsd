#!/usr/bin/env python3
import sys, os, pathlib

ud, iid, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
key = os.environ.get("LAB_SSH_PUBKEY")
if not key or not pathlib.Path(key).is_file():
    sys.exit("give LAB_SSH_PUBKEY the path to a public key file (no credentials are kept in the repository)")
pub = pathlib.Path(key).read_text().strip()

d = pathlib.Path(outdir)
d.mkdir(parents=True, exist_ok=True)
(d / "user-data").write_text(pathlib.Path(ud).read_text().replace("__LAB_SSH_PUBKEY__", pub))
(d / "meta-data").write_text(f"instance-id: {iid}\nlocal-hostname: {iid}\n")
(d / "vendor-data").write_text("")
print(f"wrote {d}/{{user-data,meta-data,vendor-data}}")
