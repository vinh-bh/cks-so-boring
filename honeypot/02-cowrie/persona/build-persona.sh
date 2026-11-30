#!/usr/bin/env bash
# Tạo "persona" cho Cowrie từ dữ liệu THẬT của host (Ubuntu 24.04 trên EC2), đổi IP/hostname sang giá trị giả.
# Chạy: sudo bash build-persona.sh      (COWRIE_DIR mặc định /opt/cowrie; FAKE_IP mặc định 172.31.9.37)
#
# Kết quả: $COWRIE_DIR/persona/out/
#   persona.env   COWRIE_<SECTION>_<KEY> cho docker compose (hostname, IP giả, uname, banner SSH)
#   fs.pickle     filesystem giả = bản mặc định của Cowrie + file của host (make-fs.py)
#   ps.json       tiến trình cho lệnh `ps` (collect-ps.py)
#   txtcmds/      output của lscpu, nproc, df, mount, dmesg
# Idempotent: xóa stage/ và out/ rồi tạo lại.
set -euo pipefail

COWRIE_DIR="${COWRIE_DIR:-/opt/cowrie}"
FAKE_IP="${FAKE_IP:-172.31.9.37}"
FAKE_HOST="ip-${FAKE_IP//./-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
STAGE="$COWRIE_DIR/persona/stage"
OUT="$COWRIE_DIR/persona/out"
IMAGE="$(awk '$1=="image:" {print $2; exit}' "$COWRIE_DIR/docker-compose.yml")"

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Cần chạy bằng sudo"
[[ -n "$IMAGE" ]] || die "Không đọc được image từ $COWRIE_DIR/docker-compose.yml"

REAL_IP="$(ip -4 route get 1.1.1.1 | grep -oP 'src \K\S+')"
REAL_HOST="$(hostname)"
log "0. host thật $REAL_HOST ($REAL_IP) -> persona $FAKE_HOST ($FAKE_IP)"

# Mọi text lấy từ host đều đi qua scrub: đổi IP/hostname thật sang giá trị giả.
scrub() { sed -e "s/${REAL_IP//./\\.}/$FAKE_IP/g" -e "s/$REAL_HOST/$FAKE_HOST/g" -e "s/${REAL_HOST#ip-}/${FAKE_HOST#ip-}/g"; }
put() { local dst="$STAGE/fs$1"; mkdir -p "$(dirname "$dst")"; scrub > "$dst"; }   # put /etc/x < nguồn
txt() { local p; for p in "$@"; do mkdir -p "$OUT/txtcmds/$(dirname "$p")"; done
        local first="$OUT/txtcmds/$1"; scrub > "$first"; shift
        for p in "$@"; do cp "$first" "$OUT/txtcmds/$p"; done; }

rm -rf "$STAGE" "$OUT"; mkdir -p "$STAGE/fs" "$OUT/txtcmds"

log "1. File cấu hình hệ điều hành"
for f in /usr/lib/os-release /etc/lsb-release /etc/issue /etc/issue.net /etc/debian_version /etc/hosts \
         /etc/resolv.conf /etc/fstab /etc/crontab /etc/timezone /etc/environment /etc/shells; do
  [[ -r $f ]] && put "$f" < "$f"
done
put /etc/os-release < /usr/lib/os-release
echo "$FAKE_HOST" | put /etc/hostname
grep -v '^docker:' /etc/group | put /etc/group                 # persona không chạy Docker
cat /etc/passwd | put /etc/passwd
# sshd_config "cấu hình kém" cho khớp việc root đăng nhập được bằng mật khẩu
sed -e 's/^#\?PermitRootLogin .*/PermitRootLogin yes/' -e 's/^#\?PasswordAuthentication .*/PasswordAuthentication yes/' \
    /etc/ssh/sshd_config | put /etc/ssh/sshd_config

# /etc/shadow: cấu trúc thật, nhưng hash của root và ubuntu là hash GIẢ của mật khẩu ngẫu nhiên.
fake_hash() { openssl passwd -6 "$(openssl rand -base64 18)"; }
H_ROOT="$(fake_hash)"; H_UBUNTU="$(fake_hash)"
awk -F: -v OFS=: -v hr="$H_ROOT" -v hu="$H_UBUNTU" '$1=="root"{$2=hr} $1=="ubuntu"{$2=hu} {print}' /etc/shadow | put /etc/shadow

log "2. /proc (snapshot)"
for f in /proc/cpuinfo /proc/meminfo /proc/version /proc/cmdline /proc/loadavg; do put "$f" < "$f"; done
grep -vE 'docker|overlay|nsfs|/run/user|containerd' /proc/mounts | put /proc/mounts
cat /proc/1/cgroup | put /proc/1/cgroup                       # host thật: 0::/init.scope (container sẽ lộ /docker/...)

log "3. Home directory"
for f in .bashrc .profile; do put "/root/$f" < "/root/$f"; done
for f in .bashrc .profile .bash_logout; do put "/home/ubuntu/$f" < "/etc/skel/$f"; done
# EC2 luôn có authorized_keys. Dùng key vứt đi, KHÔNG phải key thật của bạn.
tmpk="$(mktemp -u)"; ssh-keygen -q -t ed25519 -N '' -C 'prod-web-key' -f "$tmpk"
put /home/ubuntu/.ssh/authorized_keys < "$tmpk.pub"; rm -f "$tmpk" "$tmpk.pub"

log "4. motd (giống lúc đăng nhập Ubuntu thật)"
{ run-parts --lsbsysinit /etc/update-motd.d 2>/dev/null | grep -vE 'IPv[46] address for (docker|br-)|System information as of'; echo; } | put /etc/motd   # bỏ dòng ngày giờ: file tĩnh sẽ "đóng băng" ngày

log "5. txtcmds"
lscpu | txt usr/bin/lscpu bin/lscpu
nproc | txt usr/bin/nproc bin/nproc
df -h -x overlay -x tmpfs -x efivarfs -x squashfs 2>/dev/null | txt bin/df usr/bin/df
mount | grep -vE 'docker|overlay|nsfs|/run/user|containerd|squashfs' | txt bin/mount usr/bin/mount
# dmesg: bỏ log của UFW/audit (chứa IP của bot và của bạn), bỏ MAC, bỏ dòng về Docker/veth
dmesg | grep -vE 'UFW |audit|docker|veth|br-|([0-9a-f]{2}:){5}[0-9a-f]{2}' | awk 'NR<=400' | txt bin/dmesg usr/bin/dmesg

log "6. ps.json"
python3 "$HERE/collect-ps.py" | scrub > "$OUT/ps.json"
python3 -c "import json,sys; print('ps:', len(json.load(open(sys.argv[1]))['command']['ps']), 'tiến trình')" "$OUT/ps.json"

log "7. Thời gian sửa file (để ls -l không ra ngày 2013/2024 lẫn lộn)"
find /etc /usr/bin /usr/sbin /usr/lib/os-release /root /boot -xdev -printf '%p\t%T@\n' 2>/dev/null > "$STAGE/mtimes.tsv" || true
stat -c '%Y' /usr/lib/os-release > "$STAGE/base_time"
wc -l < "$STAGE/mtimes.tsv"

log "8. Sinh fs.pickle bằng chính image Cowrie (không mạng, không capability)"
chmod -R a+rX "$STAGE" "$OUT"
docker run --rm --network none --cap-drop ALL --read-only --user 0:0 \
  -v "$STAGE:/stage:ro" -v "$OUT:/out" -v "$HERE/make-fs.py:/make-fs.py:ro" \
  "$IMAGE" /make-fs.py

log "9. persona.env"
SSH_V="$(ssh -V 2>&1)"                                        # OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024
cat > "$OUT/persona.env" <<EOF
COWRIE_HONEYPOT_HOSTNAME='$FAKE_HOST'
COWRIE_HONEYPOT_INTERNET_FACING_IP='$FAKE_IP'
COWRIE_SHELL_KERNEL_NAME='$(uname -s)'
COWRIE_SHELL_KERNEL_VERSION='$(uname -r)'
COWRIE_SHELL_KERNEL_BUILD_STRING='$(uname -v)'
COWRIE_SHELL_HARDWARE_PLATFORM='$(uname -m)'
COWRIE_SHELL_OPERATING_SYSTEM='$(uname -o)'
COWRIE_SHELL_SSH_VERSION='$SSH_V'
COWRIE_SSH_VERSION='SSH-2.0-${SSH_V%%,*}'
EOF
cat "$OUT/persona.env"

chmod -R a+rX "$OUT"; chmod -R go-rwx "$STAGE"              # stage chứa bản sao shadow (hash giả) -> chỉ root đọc
log "XONG persona: $OUT"
ls -la "$OUT"
