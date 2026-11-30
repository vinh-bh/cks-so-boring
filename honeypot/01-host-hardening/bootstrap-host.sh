#!/usr/bin/env bash
# Dựng lại hardening host (T1.2–T1.5) trên Ubuntu 24.04. Idempotent.
#
#   sudo bash bootstrap-host.sh                  # Giai đoạn 1: SSH nghe CẢ 22 và 1022, UFW mở cả hai
#   sudo bash bootstrap-host.sh --finalize-ssh   # Giai đoạn 2: bỏ 22 (CHỈ chạy sau khi đã vào được qua 1022)
#   sudo bash bootstrap-host.sh --require-sudo-password
#                                                # Giai đoạn 3: bỏ NOPASSWD (CHỈ chạy sau khi đã `sudo passwd <user>`)
set -euo pipefail

ADMIN_USER="${ADMIN_USER:-${SUDO_USER:-ubuntu}}"
ADMIN_PORT=1022
SSHD_DROPIN=/etc/ssh/sshd_config.d/00-hardening.conf
MODPROBE_CONF=/etc/modprobe.d/honeypot-hardening.conf
SUDOERS_FILE=/etc/sudoers.d/99-${ADMIN_USER}-require-password
PURGE_PKGS=(fwupd modemmanager multipath-tools udisks2 open-iscsi lxd-installer open-vm-tools cifs-utils)
KEEP_MANUAL=(openssh-server ufw rsyslog sudo unattended-upgrades chrony snapd cloud-init)
BLOCK_MODULES=(sctp rds tipc cramfs freevxfs jffs2 hfs hfsplus usb-storage)

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Cần chạy bằng sudo"
export DEBIAN_FRONTEND=noninteractive

write_sshd() {  # $1 = "both" | "admin-only"
  local ports="Port $ADMIN_PORT"
  [[ "$1" == "both" ]] && ports=$'Port 22\nPort '"$ADMIN_PORT"
  cat > "$SSHD_DROPIN" <<EOF
# T1.2 + T1.3. File tên 00-... để thắng các file khác trong sshd_config.d (giá trị đầu tiên thắng).
$ports
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
  sshd -t
  systemctl daemon-reload            # chạy sshd-socket-generator
  systemctl restart ssh.socket       # áp cổng mới (phiên đang mở không bị ngắt)
  sshd -T | grep -E '^(port|passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '
  ss -tlnH | awk '{print $4}' | grep -E ':(22|'"$ADMIN_PORT"')$' || true
}

case "${1:-}" in
  --finalize-ssh)
    log "Giai đoạn 2: SSH chỉ còn cổng $ADMIN_PORT"
    write_sshd admin-only
    ufw delete allow 22/tcp || true
    ufw status verbose
    exit 0 ;;
  --require-sudo-password)
    log "Giai đoạn 3: sudo phải hỏi mật khẩu"
    passwd -S "$ADMIN_USER" | awk '{print $2}' | grep -qx P || die "$ADMIN_USER chưa có mật khẩu. Chạy trước: sudo passwd $ADMIN_USER"
    tmp=$(mktemp); echo "$ADMIN_USER ALL=(ALL) ALL" > "$tmp"
    visudo -cf "$tmp" >/dev/null || die "sudoers không hợp lệ"
    install -m 0440 "$tmp" "$SUDOERS_FILE"; rm -f "$tmp"
    sudo -l -U "$ADMIN_USER" | tail -3
    echo "Rule khớp SAU CÙNG thắng: $SUDOERS_FILE (99-) thắng 90-cloud-init-users. Thử bằng phiên mới: sudo -k; sudo id"
    exit 0 ;;
  "") ;;
  *) die "Tham số không hợp lệ: $1" ;;
esac

log "0. Thông tin"
. /etc/os-release; echo "$PRETTY_NAME | kernel $(uname -r) | admin=$ADMIN_USER"
echo "packages_before=$(dpkg -l | grep -c '^ii')"

log "1. Múi giờ UTC"
timedatectl set-timezone UTC; timedatectl | grep -i 'time zone'

log "2. SSH (T1.2 + T1.3): nghe CẢ 22 và $ADMIN_PORT trong giai đoạn chuyển tiếp"
write_sshd both

log "3. UFW (T1.4)"
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed
ufw allow 22/tcp
ufw allow "$ADMIN_PORT"/tcp
ufw logging low
ufw --force enable
ufw status verbose

log "4. Gỡ package thừa (T1.5 phần 3)"
present=(); for p in "${KEEP_MANUAL[@]}"; do dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null | grep -q '^ii' && present+=("$p"); done
apt-mark manual "${present[@]}" >/dev/null; echo "apt-mark manual: ${present[*]}"
to_purge=(); for p in "${PURGE_PKGS[@]}"; do dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null | grep -q '^ii' && to_purge+=("$p"); done
if ((${#to_purge[@]})); then
  echo "purge: ${to_purge[*]}"
  apt-get -y -q purge "${to_purge[@]}"
fi
apt-get -y -q autoremove --purge
echo "packages_after=$(dpkg -l | grep -c '^ii')"

log "5. Chặn kernel module (T1.5 phần 4)"
{
  echo "# Honeypot hardening (T1.5 phần 4). install /bin/false chặn cả autoload lẫn modprobe gõ tay."
  echo "# KHÔNG chặn: overlay (Docker), vfat (/boot/efi). squashfs là builtin. dccp không có trong kernel."
  for m in "${BLOCK_MODULES[@]}"; do printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m"; done
} > "$MODPROBE_CONF"
for m in sctp_diag "${BLOCK_MODULES[@]}"; do modprobe -r "${m//-/_}" 2>/dev/null || true; done
update-initramfs -u >/dev/null
echo "showconfig: $(modprobe --showconfig | grep -cE "^(install|blacklist) ($(IFS='|'; echo "${BLOCK_MODULES[*]//-/_}"))\b") dòng (mong đợi 18)"
modprobe -n -v sctp

log "6. User và group (T1.5 phần 6)"
if id -nG "$ADMIN_USER" | tr ' ' '\n' | grep -qx lxd; then gpasswd -d "$ADMIN_USER" lxd; fi
id "$ADMIN_USER"
passwd -S root

log "7. Kiểm tra cuối"
systemctl --failed --no-legend || true
ss -tulpnH | awk '{print $1, $5, $7}' | sort -u

log "XONG giai đoạn 1."
cat <<EOF
Việc tiếp theo:
  a) Security Group: thêm inbound TCP $ADMIN_PORT, Source = IP của bạn.
  b) Thử từ máy bạn: ssh -p $ADMIN_PORT honeypot
  c) Vào được rồi mới chạy: sudo bash $0 --finalize-ssh
  d) sudo passwd $ADMIN_USER   rồi   sudo bash $0 --require-sudo-password
EOF
