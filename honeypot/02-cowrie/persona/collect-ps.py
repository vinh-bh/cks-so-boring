#!/usr/bin/env python3
"""Chụp danh sách tiến trình của host thành định dạng cmdoutput.json của Cowrie ([shell] processes).

Giống scripts/createdynamicprocess.py của Cowrie nhưng chỉ dùng thư viện chuẩn (host không có psutil)
và LỌC BỎ những thứ không thuộc persona: Docker/containerd, chính Cowrie, phiên SSH quản trị, user ubuntu.
"""
import json
import re
import subprocess
import time

HIDE = re.compile(
    r"docker|containerd|twistd|cowrie|sshd: ubuntu|sshd-session|sudo |collect-ps|build-persona|"
    r"run-parts|ps -eo|\bsleep\b|python3 .*collect"
)

fmt = ["user:32", "pid", "pcpu", "pmem", "rss", "vsz", "lstart", "tty", "stat", "times", "args"]
out = subprocess.run(
    ["ps", "-e", "--no-headers"] + [a for f in fmt for a in ("-o", f + "=")],
    capture_output=True, text=True, check=True,
).stdout

procs = []
for line in out.splitlines():
    p = line.split(None, 14)
    if len(p) < 15:
        continue
    user, pid, cpu, mem, rss, vsz = p[0], int(p[1]), float(p[2]), float(p[3]), int(p[4]), int(p[5])
    start = time.strptime(" ".join(p[6:11]), "%a %b %d %H:%M:%S %Y")
    tty, stat, cputime, cmd = p[11], p[12], float(p[13]), p[14]
    if user == "ubuntu" or HIDE.search(cmd):
        continue
    procs.append({
        "USER": user, "PID": pid, "CPU": cpu, "MEM": mem,
        "RSS": rss * 1024, "VSZ": vsz * 1024,          # ps in KiB, Cowrie dùng byte (như psutil)
        "START": time.strftime("%b%d", start),
        "TTY": "?" if tty == "?" else tty,
        "STAT": stat, "TIME": cputime, "COMMAND": cmd,
    })

print(json.dumps({"command": {"ps": procs}}, indent=2, sort_keys=True))
