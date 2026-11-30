#!/usr/bin/env bash
# T2.0: Cài Docker Engine từ repo chính thức + hardening daemon.
# Chạy: sudo bash install-docker.sh
# Idempotent: chạy lại nhiều lần vẫn cho cùng kết quả.
set -euo pipefail

DOCKER_KEY_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
KEYRING=/etc/apt/keyrings/docker.asc
SOURCES=/etc/apt/sources.list.d/docker.sources
DAEMON_JSON=/etc/docker/daemon.json
ADMIN_USER="${ADMIN_USER:-${SUDO_USER:-ubuntu}}"   # user quản trị (azureuser trên Azure, ubuntu trên AWS)

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Cần chạy bằng sudo: sudo bash $0"

. /etc/os-release
[[ "$ID" == "ubuntu" ]] || die "Script này chỉ dành cho Ubuntu (đang là: $ID)"
CODENAME="$VERSION_CODENAME"
ARCH="$(dpkg --print-architecture)"

export DEBIAN_FRONTEND=noninteractive

log "1. Cài công cụ cần thiết"
# Xóa repo Docker cũ (nếu có, có thể đang sai) TRƯỚC lần apt-get update đầu tiên.
# Bước 3 sẽ ghi lại file này từ đầu, nên script vẫn idempotent.
rm -f "$SOURCES"
apt-get update -q
apt-get install -y -q ca-certificates curl gnupg

log "2. Tải và XÁC MINH GPG key của Docker"
install -m 0755 -d /etc/apt/keyrings
tmpkey="$(mktemp)"
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o "$tmpkey"
fpr="$(gpg --show-keys --with-colons "$tmpkey" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')"
[[ "$fpr" == "$DOCKER_KEY_FPR" ]] || { rm -f "$tmpkey"; die "Fingerprint KHÔNG khớp: $fpr"; }
install -m 0644 "$tmpkey" "$KEYRING"
rm -f "$tmpkey"
echo "Fingerprint khớp: $fpr"

log "3. Ghi repo Docker (ubuntu/$CODENAME/$ARCH)"
cat > "$SOURCES" <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $CODENAME
Components: stable
Architectures: $ARCH
Signed-By: $KEYRING
EOF
cat "$SOURCES"
apt-get update -q

log "4. Cài Docker Engine"
PKGS=(docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin)
apt-get install -y -q "${PKGS[@]}"
apt-mark manual "${PKGS[@]}" >/dev/null

log "5. Hardening daemon: $DAEMON_JSON"
install -m 0755 -d /etc/docker
if [[ -f "$DAEMON_JSON" ]] && ! grep -q '"no-new-privileges"' "$DAEMON_JSON"; then
  cp -a "$DAEMON_JSON" "$DAEMON_JSON.bak.$(date +%s)"
  echo "Đã sao lưu file daemon.json cũ"
fi
cat > "$DAEMON_JSON" <<'EOF'
{
  "no-new-privileges": true,
  "icc": false,
  "live-restore": true,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
EOF
dockerd --validate --config-file "$DAEMON_JSON"
systemctl enable --now docker >/dev/null
systemctl restart docker
systemctl is-active docker

log "6. Kiểm tra: $ADMIN_USER KHÔNG nằm trong group docker"
if id -nG "$ADMIN_USER" | tr ' ' '\n' | grep -qx docker; then
  echo "CẢNH BÁO: $ADMIN_USER đang ở trong group docker (= root không cần mật khẩu)."
  echo "Gỡ ra bằng: sudo gpasswd -d $ADMIN_USER docker"
else
  echo "OK: $ADMIN_USER không có trong group docker"
fi
getent group docker

log "7. Kiểm tra cấu hình đã có hiệu lực"
docker version --format 'Client {{.Client.Version}} / Server {{.Server.Version}}'
docker info --format 'LoggingDriver={{.LoggingDriver}} LiveRestore={{.LiveRestoreEnabled}}'
docker info --format '{{range .SecurityOptions}}{{println .}}{{end}}'
docker run --rm hello-world | grep -m1 'Hello from Docker'
ls -l /var/run/docker.sock

log "8. Docker đã thêm gì vào iptables (cho T1.4 câu 5)"
echo "--- filter ---"; iptables -S | grep -i docker || true
echo "--- nat ---";    iptables -t nat -S | grep -i docker || true
echo "--- DOCKER-USER ---"; iptables -S DOCKER-USER || true

log "9. Host vẫn ổn"
ufw status verbose | head -8
ss -tulpn | grep -vE '127\.0\.0\.5[34]|::1' || true

log "XONG. Mở một phiên SSH MỚI để chắc chắn vẫn vào được: ssh -p 1022 honeypot"
