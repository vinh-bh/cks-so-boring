#!/usr/bin/env python3
"""Sinh seccomp profile allowlist cho Cowrie (T2.3).
   python3 make-profile.py allow.txt LOG|ERRNO > cowrie.json
allow.txt: mỗi dòng một tên syscall ('#' là chú thích). clone/clone3/socket có rule riêng bên dưới."""
import json, sys
names = sorted({l.split('#')[0].strip() for l in open(sys.argv[1])} - {''})
mode = sys.argv[2].upper()
ENOSYS, EPERM = 38, 1
CLONE_NS_MASK = 0x7E020000   # CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET (giống profile Docker)
AF_UNIX, AF_INET, AF_INET6 = 1, 2, 10
rules = [
    {"names": names, "action": "SCMP_ACT_ALLOW"},
    # clone3 truyền cờ qua con trỏ struct → seccomp KHÔNG đọc được để lọc. Trả ENOSYS để glibc
    # tự lùi về clone(), nơi cờ nằm trong thanh ghi và lọc được (Docker làm y hệt).
    {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": ENOSYS},
    # clone() chỉ để tạo thread/process: cấm mọi cờ tạo namespace mới (đặc biệt CLONE_NEWUSER,
    # cái không cần capability nào).
    {"names": ["clone"], "action": "SCMP_ACT_ALLOW",
     "args": [{"index": 0, "value": CLONE_NS_MASK, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]},
] + [
    # socket(): chỉ UNIX/IPv4/IPv6. Không netlink, packet, vsock, bluetooth, alg...
    {"names": ["socket"], "action": "SCMP_ACT_ALLOW",
     "args": [{"index": 0, "value": af, "op": "SCMP_CMP_EQ"}]} for af in (AF_UNIX, AF_INET, AF_INET6)
]
prof = {
    "defaultAction": {"LOG": "SCMP_ACT_LOG", "ERRNO": "SCMP_ACT_ERRNO"}[mode],
    "defaultErrnoRet": EPERM,
    # Chỉ ABI x86_64. Gọi qua ABI x86 32-bit (int 0x80) hay x32 thì không khớp arch nào trong filter
    # → bị chặn. Với allowlist, thiếu arch = an toàn hơn; với blocklist, thiếu arch mới là lỗ hổng.
    "architectures": ["SCMP_ARCH_X86_64"],
    "syscalls": rules,
}
if mode == "ERRNO":
    # Ghi log mỗi lần bị từ chối (ERRNO) vào kernel log (type=1326 code=0x50001) để theo dõi
    # khi chạy thật. Cần "errno" có trong /proc/sys/kernel/seccomp/actions_logged.
    prof["flags"] = ["SECCOMP_FILTER_FLAG_LOG"]
json.dump(prof, sys.stdout, indent=2); print()
print(f"{len(names)} syscall vô điều kiện + clone(lọc cờ) + socket(lọc AF) = {len(names)+2} được phép; "
      f"clone3→ENOSYS; defaultAction={prof['defaultAction']}", file=sys.stderr)
