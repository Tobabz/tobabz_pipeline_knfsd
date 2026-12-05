#!/usr/bin/env python3
import pathlib
import socket
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 19123
marker_path = (sys.argv[2] if len(sys.argv) > 2
               else "/sys/kernel/tracing/trace_marker")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.0.0.1", port))
marker = pathlib.Path(marker_path)
while True:
    data, addr = s.recvfrom(1024)
    if not addr[0].startswith("10.0."):
        continue
    text = data.decode("utf-8", "replace").replace("\n", " ")[:500]
    marker.write_text(text)
    s.sendto(b"ok", addr)
