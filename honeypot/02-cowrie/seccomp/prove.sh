#!/usr/bin/env bash
# Chứng minh seccomp: gọi một số syscall "nguy hiểm" bên trong container, in kết quả.
#   sudo bash prove.sh cowrie       # profile hiện tại của container thật
#   sudo bash prove.sh cowrie-sc    # container thử
set -u
C=${1:-cowrie}
echo "== $C: SecurityOpt=$(docker inspect -f '{{.HostConfig.SecurityOpt}}' "$C")"
docker exec -i "$C" /cowrie/cowrie-env/bin/python3 - <<'PY'
import ctypes, os, socket, errno
libc = ctypes.CDLL(None, use_errno=True)
def sc(name, nr, *a):
    r = libc.syscall(nr, *[ctypes.c_long(x) for x in a]); e = ctypes.get_errno()
    print(f"  {name:38} -> " + ("ALLOWED (ret=%d)" % r if r >= 0 else f"BLOCKED/err {errno.errorcode.get(e,e)}"))
    if r >= 0 and name.startswith("memfd"): os.close(r)
sc("memfd_create (fileless malware)",   319, ctypes.addressof(ctypes.create_string_buffer(b"x")), 0)
sc("ptrace(PTRACE_TRACEME)",            101, 0, 0, 0, 0)
sc("personality(query)",                135, 0xffffffff)
sc("io_uring_setup",                    425, 1, 0)
sc("unshare(CLONE_NEWUSER)",            272, 0x10000000)
sc("keyctl(GET_KEYRING_ID)",            250, 0, -3, 0)
sc("mount",                             165, 0, 0, 0, 0, 0)
for fam, nm in ((16, "AF_NETLINK"), (40, "AF_VSOCK"), (2, "AF_INET")):
    try: s = socket.socket(fam, socket.SOCK_DGRAM if fam != 16 else socket.SOCK_RAW, 0); s.close(); print(f"  socket({nm}){'':28} -> ALLOWED")
    except OSError as e: print(f"  socket({nm}){'':28} -> BLOCKED/err {errno.errorcode.get(e.errno, e.errno)}")
import threading; t = threading.Thread(target=lambda: None); t.start(); t.join(); print("  thread (clone3->ENOSYS->clone)        -> OK")
PY
