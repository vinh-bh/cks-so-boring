#!/usr/bin/env bash
# Chứng minh AppArmor: thử những việc kẻ có RCE trong Cowrie sẽ làm.  sudo bash prove-aa.sh <container>
set -u
C=${1:-cowrie}
echo "== $C: AppArmor=$(docker inspect -f '{{.AppArmorProfile}}' "$C")"
docker exec -i "$C" /cowrie/cowrie-env/bin/python3 - <<'PY'
import os, shutil, subprocess, errno
def t(name, f):
    try: r = f(); print(f"  {name:52} -> ALLOWED {r if r is not None else ''}")
    except OSError as e: print(f"  {name:52} -> BLOCKED {errno.errorcode.get(e.errno, e.errno)}")
V = "/cowrie/cowrie-git/var/lib/cowrie/.x"
# Volume var KHÔNG noexec: thả binary vào đó rồi chạy là đường RCE kinh điển
t("copy python3 -> var volume", lambda: shutil.copy("/usr/bin/python3.13", V) and None)
t("exec binary from var volume", lambda: subprocess.run([V, "-c", "print('pwned')"], capture_output=True).stdout.strip())
t("read /proc/kallsyms", lambda: len(open("/proc/kallsyms").read(64)))
t("read /proc/1/environ (secrets in env?)", lambda: len(open("/proc/1/environ","rb").read()))
t("read /sys/firmware/dmi (lộ phần cứng)", lambda: os.listdir("/sys/firmware"))
t("write /cowrie/cowrie-git/var/log/cowrie/ok.txt", lambda: open("/cowrie/cowrie-git/var/log/cowrie/ok.txt","w").write("x"))
t("write /tmp/ok.txt", lambda: open("/tmp/ok.txt","w").write("x"))
for p in (V, "/cowrie/cowrie-git/var/log/cowrie/ok.txt", "/tmp/ok.txt"):
    try: os.unlink(p)
    except OSError: pass
PY
