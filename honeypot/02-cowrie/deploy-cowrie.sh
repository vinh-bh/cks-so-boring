#!/usr/bin/env bash
# Triển khai Cowrie (docker compose) lên /opt/cowrie. Idempotent.
# Chạy trên VM: sudo bash ~/honeypot/cowrie/deploy-cowrie.sh
# Yêu cầu: đã chạy install-docker.sh; sshd quản trị KHÔNG còn nghe cổng 22 (bootstrap-host.sh --finalize-ssh).
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DST=/opt/cowrie

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Cần chạy bằng sudo"

log "0. Kiểm tra trước"
if ss -tlnpH 'sport = :22' | grep -q sshd; then die "sshd vẫn nghe cổng 22. Chạy bootstrap-host.sh --finalize-ssh trước."; fi
docker compose version

log "1. Copy cấu hình vào $DST (root sở hữu, container chỉ đọc)"
install -d -m 0755 "$DST" "$DST/etc" "$DST/persona"
install -m 0644 "$SRC/docker-compose.yml" "$DST/"
install -m 0644 "$SRC/etc/cowrie.cfg" "$SRC/etc/userdb.txt" "$DST/etc/"
install -m 0755 "$SRC/persona/build-persona.sh" "$SRC/persona/collect-ps.py" "$DST/persona/"
install -m 0644 "$SRC/persona/make-fs.py" "$DST/persona/"

log "2. Rule egress (DOCKER-USER) + systemd unit để có lại sau reboot"
install -m 0755 "$SRC/egress/cowrie-egress.sh" /usr/local/sbin/cowrie-egress.sh
install -m 0644 "$SRC/egress/cowrie-egress.service" /etc/systemd/system/cowrie-egress.service
systemctl daemon-reload
systemctl enable cowrie-egress.service >/dev/null
systemctl restart cowrie-egress.service
systemctl is-active cowrie-egress.service

log "2b. Seccomp profile (T2.3): sinh từ allowlist"
install -d -m 0755 "$DST/seccomp" "$DST/apparmor" "$DST/egress"
install -m 0644 "$SRC/seccomp/allow.txt" "$SRC/seccomp/make-profile.py" "$SRC/seccomp/num2name.py" \
  "$SRC/seccomp/syscall_64.tbl" "$SRC/seccomp/run-test.sh" "$SRC/seccomp/workload.sh" "$SRC/seccomp/prove.sh" "$DST/seccomp/"
python3 "$DST/seccomp/make-profile.py" "$DST/seccomp/allow.txt" ERRNO > "$DST/seccomp/cowrie.json.new"
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$DST/seccomp/cowrie.json.new"
mv "$DST/seccomp/cowrie.json.new" "$DST/seccomp/cowrie.json"

log "2c. AppArmor profile (T2.4): nạp + để apparmor.service nạp lại lúc boot"
install -m 0644 "$SRC/apparmor/cowrie" /etc/apparmor.d/cowrie
install -m 0644 "$SRC/apparmor/prove-aa.sh" "$DST/apparmor/"
apparmor_parser -r -W /etc/apparmor.d/cowrie
grep -qx 'cowrie (enforce)' /sys/kernel/security/apparmor/profiles || die "AppArmor profile cowrie chưa ở enforce"
install -m 0644 "$SRC/egress/test-egress.sh" "$DST/egress/"

log "3. Kéo image theo digest"
docker compose -f "$DST/docker-compose.yml" pull -q

log "4. Persona"
bash "$DST/persona/build-persona.sh"

log "5. Chạy Cowrie"
cd "$DST"
docker compose config -q
docker compose up -d --force-recreate
sleep 8
docker compose ps
docker logs --tail 25 cowrie 2>&1

log "6. Cổng"
ss -tlnpH | awk '{print $4, $6}'
iptables -S DOCKER-USER

log "XONG. Kiểm tra tư thế: sudo bash ~/honeypot/check-posture.sh cowrie"
