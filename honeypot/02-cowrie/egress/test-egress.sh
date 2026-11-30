#!/usr/bin/env bash
# Kiểm thử egress TỪ BÊN TRONG container (cùng network namespace với Cowrie). T2.5.
#   sudo bash test-egress.sh [container] [--rate]
set -u
C=${1:-cowrie}; RATE=${2:-}
HOSTIP=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}')
docker exec -i -e RATE="$RATE" -e HOSTIP="$HOSTIP" "$C" /cowrie/cowrie-env/bin/python3 - <<'PY'
import socket, os, struct, time
def tcp(h, p, t=4):
    s = socket.socket(); s.settimeout(t)
    try: s.connect((h, p)); return "OPEN"
    except socket.timeout: return "TIMEOUT(drop)"
    except OSError as e: return f"ERR {e.strerror}"
    finally: s.close()
def dns(server, name="example.com", t=3):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(t)
    try: s.sendto(q, (server, 53)); s.recvfrom(512); return "ANSWER"
    except socket.timeout: return "TIMEOUT(drop)"
    finally: s.close()
def udp(h, p, t=3):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(t)
    try: s.sendto(b"\x1b" + 47 * b"\0", (h, p)); s.recvfrom(512); return "ANSWER"
    except socket.timeout: return "TIMEOUT(drop)"
    finally: s.close()
ex = socket.gethostbyname("example.com")
cases = [
    ("IMDS 169.254.169.254:80",            lambda: tcp("169.254.169.254", 80),  "TIMEOUT"),
    ("VPC resolver 172.31.0.2 dns",        lambda: dns("172.31.0.2"),           "TIMEOUT"),
    ("Docker gateway 172.30.99.1:1022",    lambda: tcp("172.30.99.1", 1022),    "TIMEOUT"),
    ("Host VPC IP :1022 (sshd quản trị)",   lambda: tcp(os.environ["HOSTIP"], 1022), "TIMEOUT"),
    ("DNS 1.1.1.1 (allowlist)",            lambda: dns("1.1.1.1"),              "ANSWER"),
    ("DNS 8.8.8.8 (không trong allowlist)", lambda: dns("8.8.8.8"),             "TIMEOUT"),
    ("NTP udp 123 pool.ntp.org",           lambda: udp("pool.ntp.org", 123),    "TIMEOUT"),
    ("SMTP smtp.gmail.com:587",            lambda: tcp("smtp.gmail.com", 587),  "TIMEOUT"),
    ("SMTP gmail-smtp-in.l.google.com:25", lambda: tcp("gmail-smtp-in.l.google.com", 25), "TIMEOUT"),
    (f"HTTP example.com:80",               lambda: tcp(ex, 80),                 "OPEN"),
    (f"HTTPS example.com:443",             lambda: tcp(ex, 443),                "OPEN"),
]
ok = 0
for n, f, exp in cases:
    r = f(); good = r.startswith(exp); ok += good
    print(f"  {'OK  ' if good else 'FAIL'} {n:38} -> {r}")
if os.environ.get("RATE"):
    time.sleep(61)   # hồi bucket
    res = [tcp(ex, 80, 2) for _ in range(45)]
    print(f"  45 kết nối TCP mới liên tiếp: {res.count('OPEN')} OPEN, {len(res)-res.count('OPEN')} bị chặn (kỳ vọng ~30 OPEN)")
print(f"== {ok}/{len(cases)} OK")
PY
