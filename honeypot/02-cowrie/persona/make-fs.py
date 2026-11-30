#!/cowrie/cowrie-env/bin/python3
"""Sinh fs.pickle cho persona. Chạy BÊN TRONG image Cowrie (build-persona.sh gọi), không mạng.

Đầu vào:  /stage/fs/**        file lấy từ host (đã scrub IP/hostname)
          /stage/mtimes.tsv   "<đường dẫn>\t<mtime>" của host
          /stage/base_time    mtime mặc định cho node không có trên host
Đầu ra:   /out/fs.pickle

Node của Cowrie: [name, type, uid, gid, size, mode, ctime, contents, target, realfile]
contents = list node con (thư mục) hoặc bytes (file nhúng sẵn nội dung).
"""
import os
import pickle
import posixpath
import re

SRC = "/cowrie/cowrie-git/src/cowrie/data/fs.pickle"
A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2

tree = pickle.load(open(SRC, "rb"))
BASE = float(open("/stage/base_time").read().strip())

# Quyền của file theo persona (mặc định root:root 0644)
PERMS = {
    "/etc/shadow": (0, 42, 0o100640),
    "/home/ubuntu/.ssh/authorized_keys": (1000, 1000, 0o100600),
}


def child(d, name):
    return next((c for c in d[A_CONTENTS] if c[A_NAME] == name), None)


def resolve(path, depth=0):
    """Trả về node tại path, đi theo symlink (bin -> usr/bin). None nếu không có."""
    node, cur = tree, "/"
    for part in [p for p in path.split("/") if p]:
        while node[A_TYPE] == T_LINK:
            node = resolve(posixpath.normpath(posixpath.join(posixpath.dirname(cur), node[A_TARGET])), depth + 1)
            if node is None or depth > 16:
                return None
        if node[A_TYPE] != T_DIR:
            return None
        node = child(node, part)
        cur = posixpath.join(cur, part)
        if node is None:
            return None
    return node


def mkdirs(path, uid=0, gid=0, mode=0o40755):
    node, cur = tree, "/"
    for part in [p for p in path.split("/") if p]:
        cur = posixpath.join(cur, part)
        c = child(node, part)
        if c is None:
            c = [part, T_DIR, uid, gid, 4096, mode, BASE, [], None, None]
            node[A_CONTENTS].append(c)
        elif c[A_TYPE] == T_LINK:
            c = resolve(cur)
        node = c
    return node


def put_file(path, data, uid=0, gid=0, mode=0o100644, mtime=BASE):
    parent = mkdirs(posixpath.dirname(path))
    name = posixpath.basename(path)
    old = child(parent, name)
    if old is not None:
        parent[A_CONTENTS].remove(old)
    parent[A_CONTENTS].append([name, T_FILE, uid, gid, len(data), mode, mtime, data, None, None])


def remove(path):
    parent = resolve(posixpath.dirname(path))
    node = parent and child(parent, posixpath.basename(path))
    if node is not None:
        parent[A_CONTENTS].remove(node)
        print("removed", path)


# 1. User mặc định "phil" -> "ubuntu" (như AMI Ubuntu trên EC2)
remove("/home/phil")
mkdirs("/home/ubuntu", 1000, 1000, 0o40750)
mkdirs("/home/ubuntu/.ssh", 1000, 1000, 0o40700)
mkdirs("/root/.ssh", 0, 0, 0o40700)

# 2. Binary Debian 12 -> tên của Ubuntu 24.04
usrbin = resolve("/usr/bin")
for c in usrbin[A_CONTENTS]:
    if c[A_NAME] == "perl5.36.0":
        c[A_NAME] = "perl5.38.2"

# 3. Nhúng file từ host
mt = {}
for line in open("/stage/mtimes.tsv", errors="ignore"):
    p, _, t = line.rstrip("\n").rpartition("\t")
    if p:
        mt[p] = float(t)

n = 0
for root, _, files in os.walk("/stage/fs"):
    for f in files:
        real = os.path.join(root, f)
        vpath = real[len("/stage/fs"):]
        uid, gid, mode = PERMS.get(vpath, (1000, 1000, 0o100644) if vpath.startswith("/home/ubuntu/") else (0, 0, 0o100644))
        put_file(vpath, open(real, "rb").read(), uid, gid, mode, mt.get(vpath, BASE))
        n += 1
print("embedded", n, "files")

# 4. Thời gian: lấy mtime thật của host cho mọi đường dẫn có trên host
ALIAS = [("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"), ("/lib/", "/usr/lib/")]
hit = 0


def walk(node, path):
    global hit
    for c in node[A_CONTENTS] if node[A_TYPE] == T_DIR and isinstance(node[A_CONTENTS], list) else []:
        p = posixpath.join(path, c[A_NAME])
        q = p
        for a, b in ALIAS:
            if q.startswith(a):
                q = b + q[len(a):]
        if q in mt:
            c[A_CTIME] = mt[q]
            hit += 1
        elif not p.startswith(("/proc", "/sys", "/dev")) and c[A_CTIME] < BASE - 86400 * 365:
            c[A_CTIME] = BASE                  # node quá cũ (2013...) -> ngày build AMI
        walk(c, p)


tree[A_CTIME] = BASE
walk(tree, "/")
print("mtime from host:", hit)

# 5. Kiểm tra: còn dấu vết mặc định nào không?
BAD = re.compile(rb"phil|nas3|svr04|VBox|vboxsf")
def scan(node, path):
    for c in node[A_CONTENTS] if node[A_TYPE] == T_DIR and isinstance(node[A_CONTENTS], list) else []:
        p = posixpath.join(path, c[A_NAME])
        if BAD.search(c[A_NAME].encode()) or (c[A_TYPE] == T_FILE and isinstance(c[A_CONTENTS], bytes) and BAD.search(c[A_CONTENTS])):
            print("WARN còn dấu vết mặc định:", p)
        scan(c, p)


scan(tree, "/")
with open("/out/fs.pickle", "wb") as f:
    pickle.dump(tree, f)
print("wrote /out/fs.pickle", os.path.getsize("/out/fs.pickle"), "bytes")
