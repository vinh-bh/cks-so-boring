#!/usr/bin/env python3
"""Đọc kernel log (stdin), lấy các dòng seccomp type=1326 / audit SECCOMP, in tên syscall và số lần.
   journalctl -k --since ... | python3 num2name.py syscall_64.tbl"""
import re, sys, collections
tbl = {}
for l in open(sys.argv[1]):
    f = l.split()
    if f and not f[0].startswith('#') and len(f) >= 3 and f[1] in ('common', '64'):
        tbl[int(f[0])] = f[2]
cnt = collections.Counter(); comm = collections.Counter()
for l in sys.stdin:
    if 'type=1326' not in l and 'SECCOMP' not in l: continue
    m = re.search(r'\bsyscall=(\d+)', l); a = re.search(r'\barch=([0-9a-f]+)', l)
    if not m: continue
    n = int(m.group(1)); arch = a.group(1) if a else '?'
    name = tbl.get(n, f'#{n}') if arch == 'c000003e' else f'arch={arch}:#{n}'
    cnt[name] += 1
    c = re.search(r'comm="([^"]*)"', l); comm[(name, c.group(1) if c else '?')] += 1
for k, v in sorted(cnt.items()): print(f"{k}\t{v}")
print("--- theo comm:", file=sys.stderr)
for (k, c), v in sorted(comm.items()): print(f"  {k:24} {c:16} {v}", file=sys.stderr)
