#!/usr/bin/env bash
# Theo dõi sau khi bật seccomp (T2.3) + AppArmor (T2.4) + egress allowlist (T2.5). CHỈ ĐỌC.
#   sudo bash check-hardening.sh [khoảng thời gian, mặc định "24 hours ago"]
# Lưu ý: kernel log không có auditd → bị printk_ratelimit; con số là "ít nhất", không phải tuyệt đối.
set -uo pipefail
SINCE=${1:-24 hours ago}
TBL=/opt/cowrie/seccomp/syscall_64.tbl
K=$(journalctl -k --since "$SINCE" --no-pager)
echo "== Khoảng: từ '$SINCE' ($(date -u +%FT%TZ))"
echo "== Container: $(docker inspect -f '{{.State.Status}} restarts={{.RestartCount}} started={{.State.StartedAt}} apparmor={{.AppArmorProfile}}' cowrie)"
echo
echo "== 1. Seccomp bị chặn (type=1326, comm=python3; clone3 là bình thường: ENOSYS → glibc lùi về clone)"
grep 'type=1326' <<<"$K" | grep 'comm="python3"' | python3 /opt/cowrie/seccomp/num2name.py "$TBL" 2>/dev/null | grep -v '^clone3' || true
echo "   (clone3: $(grep 'type=1326' <<<"$K" | grep -c 'syscall=435 '))"
echo
echo "== 2. AppArmor DENIED (profile cowrie)"
grep 'apparmor="DENIED"' <<<"$K" | grep 'profile="cowrie"' | grep -oE 'operation="[^"]*"|name="[^"]*"|requested_mask="[^"]*"' | paste - - - | sort | uniq -c | sort -rn | head -20
echo
echo "== 3. Egress bị chặn (theo đích:cổng, che IP nguồn)"
grep -oE 'COWRIE-(EGRESS|TO-HOST)-DROP .*' <<<"$K" | grep -oE '^COWRIE-[A-Z-]+|DST=[0-9.]+|PROTO=[A-Z]+|DPT=[0-9]+' | paste - - - - | sort | uniq -c | sort -rn | head -20
echo
echo "== 4. Lỗi trong log Cowrie"
docker logs --since "$(date -u -d "$SINCE" +%FT%TZ)" cowrie 2>&1 | grep -iE 'traceback|operation not permitted|permission denied|EPERM|EACCES|errno' | sed -E 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/x.x.x.x/g' | sort | uniq -c | sort -rn | head -20
echo
echo "== 5. Hoạt động (để biết 24h có traffic thật không)"
docker run --rm --network none -v cowrie_cowrie-var:/v:ro --entrypoint /cowrie/cowrie-env/bin/python3 \
  "$(docker inspect -f '{{.Config.Image}}' cowrie)" -c '
import json, sys, datetime, collections
c = collections.Counter()
since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=24)
import glob
for f in glob.glob("/v/log/cowrie/cowrie.json*"):
    for l in open(f, errors="ignore"):
        try: e = json.loads(l)
        except Exception: continue
        if e.get("src_ip") == "172.30.99.1": continue
        if datetime.datetime.fromisoformat(e["timestamp"].replace("Z","+00:00")) < since: continue
        c[e["eventid"]] += 1
for k, v in c.most_common(15): print(f"   {v:6} {k}")'
