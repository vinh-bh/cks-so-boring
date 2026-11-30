#!/usr/bin/env bash
# Đo "tư thế bảo mật" của một container (CHỈ ĐỌC, không thay đổi gì).
# Dùng cho T2.1 (điểm xuất phát) và T2.2 (đo lại sau mỗi thay đổi).
#
#   sudo bash check-posture.sh [container]      # đầy đủ (docker inspect + /proc + cgroup)
#   bash check-posture.sh [container]           # không sudo: chỉ /proc + cgroup (tìm process theo UID 999)
set -uo pipefail

NAME="${1:-cowrie}"
HAS_DOCKER=0
if docker inspect "$NAME" >/dev/null 2>&1; then HAS_DOCKER=1; fi

sec() { printf '\n=== %s ===\n' "$*"; }

sec "Thời điểm"
date -u +%FT%TZ

if [[ $HAS_DOCKER -eq 1 ]]; then
  sec "1. Cấu hình theo Docker (docker inspect)"
  docker inspect "$NAME" --format '
Image          = {{.Config.Image}}
ImageID        = {{.Image}}
User           = {{.Config.User}}
Privileged     = {{.HostConfig.Privileged}}
ReadonlyRootfs = {{.HostConfig.ReadonlyRootfs}}
CapAdd         = {{.HostConfig.CapAdd}}
CapDrop        = {{.HostConfig.CapDrop}}
SecurityOpt    = {{.HostConfig.SecurityOpt}}
Memory         = {{.HostConfig.Memory}}
MemorySwap     = {{.HostConfig.MemorySwap}}
NanoCpus       = {{.HostConfig.NanoCpus}}
PidsLimit      = {{.HostConfig.PidsLimit}}
NetworkMode    = {{.HostConfig.NetworkMode}}
PortBindings   = {{json .HostConfig.PortBindings}}
Tmpfs          = {{json (index .HostConfig "Tmpfs")}}
Mounts         = {{json .Mounts}}'
  printf 'RepoDigest     = '; docker image inspect "$(docker inspect -f '{{.Config.Image}}' "$NAME")" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo "(không có)"
  PID=$(docker inspect -f '{{.State.Pid}}' "$NAME")
else
  echo "(Không gọi được docker: chạy không sudo. Tìm process theo UID 999.)"
  PID=$(pgrep -u 999 | head -1)
fi

[[ -n "${PID:-}" && -d /proc/$PID ]] || { echo "Không tìm thấy process của container"; exit 1; }

sec "2. Process thật trên host"
echo "PID=$PID"
ps -o user,uid,gid,pid,cmd -p "$PID"

sec "3. Danh tính, capabilities, NoNewPrivs, seccomp (/proc/$PID/status)"
grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp|Seccomp_filters)' "/proc/$PID/status"

sec "4. Giải mã capabilities"
for k in CapEff CapBnd; do
  v=$(awk -v k="$k:" '$1==k {print $2}' "/proc/$PID/status")
  printf '%s: ' "$k"; capsh --decode="$v" 2>/dev/null || echo "$v"
done

sec "5. AppArmor"
cat "/proc/$PID/attr/current" 2>/dev/null || echo "(không đọc được)"

sec "6. Giới hạn tài nguyên (cgroup v2)"
CG=$(awk -F: '$1=="0"{print $3}' "/proc/$PID/cgroup")
echo "cgroup=$CG"
for f in memory.max memory.swap.max memory.current pids.max pids.current cpu.max; do
  printf '%-16s = %s\n' "$f" "$(cat "/sys/fs/cgroup$CG/$f" 2>/dev/null || echo '?')"
done

sec "7. ID của container trùng với user/group nào trên host?"
U=$(awk '/^Uid:/ {print $2}' "/proc/$PID/status"); G=$(awk '/^Gid:/ {print $2}' "/proc/$PID/status")
printf 'UID %s → ' "$U"; getent passwd "$U" || echo "(không có user này trên host)"
printf 'GID %s → ' "$G"; getent group "$G" || echo "(không có group này trên host)"

sec "8. Root filesystem của container có ghi được không? (mount option của /)"
awk '$2=="/" {split($4, o, ","); print $1, $2, $3, o[1], "  (rw = ghi được, ro = chỉ đọc)"}' "/proc/$PID/mounts" 2>/dev/null || echo "(cần sudo)"

sec "9. Mạng phía host"
ss -tlnH | awk '{print $4}' | sort -u | tr '\n' ' '; echo
ip -br addr show docker0 2>/dev/null
if [[ $EUID -eq 0 ]]; then
  echo "--- DOCKER-USER ---"; iptables -S DOCKER-USER 2>/dev/null
fi
