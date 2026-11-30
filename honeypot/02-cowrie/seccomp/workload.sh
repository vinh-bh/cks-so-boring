#!/usr/bin/env bash
# Tạo traffic "giống kẻ tấn công" vào một Cowrie để thu syscall (T2.3) / kiểm thử sau khi đổi profile.
#   bash workload.sh [port]      # mặc định 22 (container thật); 2224 = container thử cowrie-sc
# Chạy trên VM, không cần sudo. Đăng nhập từ 127.0.0.1 → IP nguồn là gateway 172.30.99.1 (loại khỏi thống kê).
set -u
PORT="${1:-22}"; PW='P@ssw0rd'
ask=$(mktemp); printf '#!/bin/sh\necho "%s"\n' "$PW" > "$ask"; chmod 700 "$ask"
bad=$(mktemp); printf '#!/bin/sh\necho wrong-%s\n' "$RANDOM" > "$bad"; chmod 700 "$bad"
O=(-p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no
   -o IdentityAgent=none -o PreferredAuthentications=password -o LogLevel=ERROR -o ConnectTimeout=10 -o NumberOfPasswordPrompts=1)
sshp() { local a=$1; shift; SSH_ASKPASS="$a" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w "$@" </dev/null; }
ok=0; fail=0
chk() { if [[ $1 -eq 0 ]]; then ok=$((ok+1)); echo "  OK   $2"; else fail=$((fail+1)); echo "  FAIL $2 (rc=$1)"; fi; }

echo "== banner";      b0=$(timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT; head -1 <&3" | tr -d '\r'); echo "  $b0"; grep -q '^SSH-2.0-OpenSSH_9.6p1 Ubuntu' <<<"$b0"; chk $? banner
echo "== sai mật khẩu"; sshp "$bad" ssh "${O[@]}" root@127.0.0.1 true 2>/dev/null; [[ $? -eq 255 ]]; chk $? "wrong password rejected"
echo "== lệnh"
out=$(sshp "$ask" ssh "${O[@]}" root@127.0.0.1 'uname -a; id; cat /etc/os-release | head -2; ps aux | head -3; echo $((507*42+24))' 2>&1); chk $? "exec commands"
grep -q 21318 <<<"$out"; chk $? "arithmetic 507*42+24=21318"
echo "== shell tương tác (pty)"
printf 'ls -la /\ncd /tmp\necho hi > a.txt\ncat a.txt\nexit\n' | SSH_ASKPASS="$ask" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w ssh -tt "${O[@]}" root@127.0.0.1 >/dev/null 2>&1; chk $? "interactive shell"
echo "== wget (tải thật qua egress)"
out=$(sshp "$ask" ssh "${O[@]}" root@127.0.0.1 'wget -O /tmp/x http://example.com/; ls -la /tmp/x' 2>&1); grep -q ' /tmp/x' <<<"$out"; chk $? "wget download"
echo "== wget tới IMDS (phải thất bại)"
out=$(sshp "$ask" ssh "${O[@]}" root@127.0.0.1 'wget -T 5 -O- http://169.254.169.254/latest/meta-data/' 2>&1); ! grep -qi 'ami-id\|instance-id' <<<"$out"; chk $? "IMDS blocked"
echo "== SFTP upload + SCP"
f=$(mktemp); head -c 2048 /dev/urandom > "$f"
b=$(mktemp); printf 'put %s /tmp/up.bin\nls -l /tmp\n' "$f" > "$b"
# sftp -b bật BatchMode=yes (cấm hỏi mật khẩu) → phải ép BatchMode=no, đặt TRƯỚC -b (ssh lấy giá trị đầu tiên)
sshp "$ask" sftp -o BatchMode=no -b "$b" -P "$PORT" "${O[@]:2}" root@127.0.0.1 >/dev/null 2>&1; chk $? "sftp upload"
# scp -O: giao thức scp cũ (Cowrie không hỗ trợ fsetstat của scp-qua-sftp)
sshp "$ask" scp -O -P "$PORT" "${O[@]:2}" "$f" root@127.0.0.1:/tmp/scp.bin >/dev/null 2>&1; chk $? "scp upload"; rm -f "$b"
rm -f "$ask" "$bad" "$f"; wait 2>/dev/null
echo "== KẾT QUẢ: $ok OK, $fail FAIL"
[[ $fail -eq 0 ]]
