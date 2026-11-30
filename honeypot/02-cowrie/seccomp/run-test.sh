#!/usr/bin/env bash
# Chạy container THỬ "cowrie-sc" (127.0.0.1:2224) với một seccomp profile, chạy workload, rồi
# in các syscall mà kernel ghi lại (type=1326) trong khoảng thời gian thử. Không đụng container "cowrie".
#   sudo bash run-test.sh /opt/cowrie/seccomp/cowrie.json [giây_chờ_thêm]
#   sudo bash run-test.sh rm          # xóa container + volume thử
set -euo pipefail
cd "$(dirname "$0")"
NAME=cowrie-sc
if [[ "${1:-}" == rm ]]; then docker rm -f $NAME >/dev/null 2>&1 || true; docker volume rm cowrie-sc-var >/dev/null 2>&1 || true; echo removed; exit 0; fi
PROF=$(readlink -f "$1"); EXTRA=${2:-0}
IMAGE=$(awk '/image:/{print $2; exit}' /opt/cowrie/docker-compose.yml)
APPARMOR=${APPARMOR:-docker-default}

docker rm -f $NAME >/dev/null 2>&1 || true
# docker run --env-file KHÔNG bỏ dấu nháy như compose → làm sạch
ENVF=$(mktemp); sed -E "s/^([A-Z0-9_]+)='(.*)'$/\1=\2/" /opt/cowrie/persona/out/persona.env > "$ENVF"
# Audit không có auditd → đi qua printk, bị printk_ratelimit (10 dòng/5s) cắt mất. Tắt tạm, khôi phục khi thoát.
OLD_RL=$(cat /proc/sys/kernel/printk_ratelimit); echo 0 > /proc/sys/kernel/printk_ratelimit
trap 'echo "$OLD_RL" > /proc/sys/kernel/printk_ratelimit; rm -f "$ENVF"' EXIT
T0=$(date '+%Y-%m-%d %H:%M:%S')
# Cùng mọi cờ khóa như compose thật, chỉ khác tên, cổng, volume và seccomp
docker run -d --name $NAME --hostname ip-172-31-9-37 \
  -p 127.0.0.1:2224:2222 --env-file "$ENVF" \
  -v /opt/cowrie/etc:/cowrie/cowrie-git/etc:ro -v /opt/cowrie/persona/out:/cowrie/persona:ro \
  -v cowrie-sc-var:/cowrie/cowrie-git/var \
  --user 999:999 --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m --cap-drop ALL \
  --security-opt no-new-privileges:true --security-opt seccomp="$PROF" --security-opt apparmor="$APPARMOR" \
  --memory 512m --memory-swap 512m --cpus 0.5 --pids-limit 200 \
  --network cowrie_cowrie-net --dns 1.1.1.1 --dns 9.9.9.9 "$IMAGE" >/dev/null
for i in $(seq 30); do ss -ltn | grep -q 127.0.0.1:2224 && timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/2224; head -c 4 <&3' 2>/dev/null | grep -q SSH && break; sleep 1; done
echo "== started after ${i}s; profile=$PROF"
sudo -u ubuntu bash ./workload.sh 2224 || true
echo "== docker restart $NAME"; docker restart $NAME >/dev/null; sleep 8
sudo -u ubuntu bash ./workload.sh 2224 | tail -1 || true
sleep "$EXTRA"
echo "== status: $(docker inspect -f '{{.State.Status}} restarts={{.RestartCount}} exit={{.State.ExitCode}}' $NAME)"
grep -E '^(Seccomp|Seccomp_filters|NoNewPrivs)' /proc/$(docker inspect -f '{{.State.Pid}}' $NAME)/status
echo "== errors in container log:"; docker logs $NAME 2>&1 | grep -iE 'traceback|operation not permitted|EPERM|errno 1\b' | sort | uniq -c | head -20 || true
echo "== seccomp LOG (type=1326) since $T0:"
journalctl -k --since "$T0" --no-pager | tee /tmp/sc-kern.log | grep -c 'type=1326' || true
grep -c 'callbacks suppressed' /tmp/sc-kern.log || true
python3 ./num2name.py ./syscall_64.tbl < /tmp/sc-kern.log
