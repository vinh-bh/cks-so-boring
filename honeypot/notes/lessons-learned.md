# Kinh nghiệm rút ra (T0.1 → T2.0)

Bản tóm tắt ngắn. Chi tiết nằm trong từng file `T*.md` và `cheatsheet-*.md`.

## 1. Nguyên tắc chung

- **Đo → đổi → đo lại.** Luôn ghi trạng thái trước, rồi chứng minh hai chiều: chặn đúng thứ cần chặn **và** không làm hỏng thứ cần giữ.
- **Đừng tin file cấu hình, hãy hỏi chương trình:** `sshd -T`, `modprobe --showconfig`, `ufw show added`, `dockerd --validate`, `sudo -l`.
- **Kiểm tra từng lớp:** file trên đĩa → cấu hình chương trình đã đọc → tiến trình đang chạy → thực tế từ bên ngoài.
- **Luôn có đường lui** trước khi đổi thứ có thể khóa mình ở ngoài: giữ phiên SSH cũ, thử bằng phiên mới, Serial Console.
- **Mô phỏng trước khi làm thật:** `apt-get -s`, `modprobe -n -v`, `--validate`.
- **Checklist (CIS, Lynis) chỉ là điểm bắt đầu.** Áp nguyên checklist có thể làm hỏng hệ thống (`udf`, `overlay`). Mỗi quyết định đều phải có lý do.
- **Đọc comment trong file config trước khi Google.** Ví dụ: hai lệnh áp dụng đổi cổng nằm sẵn ở đầu `sshd_config`.
- **Cấu hình của mình đặt trong file riêng** (`00-hardening.conf`, `honeypot-hardening.conf`, `99-...`). Không sửa file của package, vì apt sẽ không ghi đè và dễ đóng gói.

## 2. SSH và sudo (T1.2–T1.3)

- **sshd: giá trị đầu tiên thắng.** File trong `sshd_config.d/` đọc theo thứ tự tên, nên đặt tên `00-...`. `50-cloud-init.conf` từng âm thầm bật lại mật khẩu.
- **sudoers thì ngược lại: rule khớp sau cùng thắng.** File `99-...` thắng. Sửa bằng `visudo -f`.
- `sshd -T` đọc **file trên đĩa**; phải `reload` thì tiến trình mới nhận.
- Tắt cả `PasswordAuthentication` **và** `KbdInteractiveAuthentication`. Với `UsePAM yes`, PAM vẫn hỏi mật khẩu được qua đường thứ hai.
- `PermitRootLogin no`: buộc vào bằng user thường rồi `sudo`, để có hai lớp (key + mật khẩu sudo) và log ghi lại ai làm gì.
- Ở shell root, `passwd` không kèm tên user sẽ **đổi mật khẩu root**, tức là mở khóa root.
- **cloud-init có thể ghi đè** file do nó tạo (`50-cloud-init.conf`, `90-cloud-init-users`).
- **Ubuntu 24.04 dùng `ssh.socket`:** systemd giữ cổng rồi truyền fd sang sshd. Đổi cổng thì cần `daemon-reload` (để chạy `sshd-socket-generator`) và `restart ssh.socket`. Restart `ssh.service` thì không đủ.
- Đổi cổng = **security through obscurity**. Lợi ích thật là trả cổng 22 cho Cowrie và tách log. Chọn cổng < 1024, ngoài dải ephemeral `32768–60999`, tránh `2222`.

## 3. Firewall (T1.4)

- **`Connection refused`** = gói tin đã tới máy nhưng không có process nghe. **`Connection timed out`** = firewall drop. Dùng điều này để biết lớp nào đang chặn.
- **UFW là frontend:** UFW sinh iptables, iptables-nft dịch sang nftables trong kernel. Rule `ufw allow` nằm trong chain `ufw-user-input`, được gọi từ **INPUT**.
- **NSG + UFW = defense in depth.** Lý do chính để có UFW trong dự án: traffic **container → host** (qua `docker0`) không đi qua NSG.
- **Docker bỏ qua UFW** với cổng publish, vì gói tin bị DNAT rồi đi qua **FORWARD**, không qua INPUT. Rule cho container đặt ở `DOCKER-USER`.
- `ufw deny` cho rule đã có thì *đổi* rule chứ không xóa. Rule deny tường minh là thừa khi default đã là deny; dùng `ufw delete`.
- Chặn chiều ra trên host Azure sẽ làm hỏng agent (`168.63.129.16`, IMDS). Chặn IMDS **cho container**, không chặn cho host.

## 4. Thu hẹp bề mặt tấn công (T1.5)

- **Image cloud là image đa dụng** (667 package). Mỗi package thừa là rủi ro không đi kèm lợi ích.
- Nhiều lỗ hổng leo thang cục bộ (LPE) kinh điển nằm đúng trong các package thừa: `snapd` + `multipathd`, `udisks2`, `pkexec`, group `lxd`.
- **Service không chỉ khởi động lúc boot.** Socket, timer và D-Bus đều đánh thức được service. Cần kiểm tra `list-sockets` và `list-timers`.
- `disable` chỉ bỏ khỏi danh sách boot; **`mask`** mới chặn mọi cách khởi động. **Gỡ package** còn tốt hơn mask.
- Mọi thứ **tự gọi ra Internet** (`motd-news`, `fwupd-refresh`) đều làm bẩn log egress của honeypot.
- **`apt-mark manual`** những package quan trọng trước khi `autoremove`. Gỡ metapackage làm package auto thành mồ côi, và `autoremove` có thể gỡ cả `ufw`, `sudo`.
- `purge` thay vì `remove`: xóa luôn file cấu hình, không để lại `rc`.
- `apt` để gõ tay; `apt-get` cho script (CLI ổn định).

## 5. Kernel module (T1.5)

- Module chạy ở **ring 0**. **Container dùng chung kernel với host**, nên mọi module nạp được trên host đều là bề mặt tấn công của container.
- **Autoload:** user thường chỉ cần gọi `socket(..., IPPROTO_SCTP)` là kernel tự nạp `sctp`. Một lệnh chỉ đọc như `ss` cũng nạp được `sctp_diag`.
- Các tầng chặn: `alias off` < `blacklist` < **`install /bin/false`** < `modules_disabled=1`. `install` chặn được cả module bị kéo theo làm dependency.
- Không chặn được module **builtin** (`modules.builtin`). Chặn xong phải **gỡ module đang nạp** (đọc cột "Used by", gỡ từ ngoài vào trong) và `update-initramfs -u`.
- **Trên Azure không chặn `udf`** (DVD provisioning), **`overlay`** (Docker), **`vfat`** (`/boot/efi`).

## 6. SUID và capabilities (T1.5, hoãn)

- **SUID** = chạy với EUID của chủ file. Mỗi binary SUID root là một cửa lên root. Kẻ tấn công cũng dùng `chmod u+s` để cài backdoor.
- **Capabilities** chia root thành khoảng 40 phần (`ping` chỉ cần `cap_net_raw`). `CAP_SYS_ADMIN` gần như root.
- Gỡ bit **bền vững** bằng `dpkg-statoverride`; `chmod u-s` sẽ bị apt đặt lại.
- **`no-new-privileges`**, **`nosuid`**, `--cap-drop=ALL` làm SUID mất tác dụng. Trong K8s là `allowPrivilegeEscalation: false`.

## 7. Lynis và audit (T0.1)

- Lynis là **audit cấu hình** (chụp ảnh trạng thái); Tracee/Falco là **runtime detection** (camera 24/7). Cần cả hai.
- Điểm cao ≠ an toàn. Có **false positive** (PKGS-7388 do định dạng deb822 và mirror Azure). Skip test thì phải ghi lý do.
- Điểm giữa chừng: **66**.

## 8. Docker và script (T2.0)

- **Group `docker` = root** không cần mật khẩu (`docker run -v /:/host`). Dùng `sudo docker`.
- Hardening daemon ngay từ đầu (`no-new-privileges`, `icc: false`, `live-restore`, giới hạn log): mọi container sau này đều được hưởng.
- **Luôn xác minh fingerprint GPG key** của repo bên thứ ba.
- Lỗi `Release file` / 404 thì kiểm tra 3 thứ khớp nhau: distro trong URL (`ubuntu`/`debian`), tên mã (`noble`), kiến trúc.
- **Script idempotent** phải tính cả ba trạng thái: máy sạch, máy đã cài xong, và **máy đang hỏng dở**.

## 9. Từ dữ liệu thật (VM đầu tiên, 17–23/11)

- **"NSG chỉ mở cho IP của tôi" phải được kiểm chứng.** Wizard tạo VM của Azure (*Allow selected ports → SSH*) tạo rule với Source = Any. Chọn "None", rồi tự thêm rule.
- **Lần tấn công đầu tiên tới sau 3 giây.** NSG phải đóng *trước khi* VM có IP public.
- Dấu hiệu NSG đang mở: `ufw.log` có hàng trăm IP nguồn lạ.
- Kẻ tấn công cũng dò honeypot (subshell, `$((19+23))`, `/proc/self/stat`).

## 10. Bảo mật thông tin cá nhân

- Không để mật khẩu hay IP trong repo (file `ssh` ở gốc repo vẫn cần xóa).
- Bật MFA cho tài khoản Azure. Run Command và VMAccess cho root trên VM mà không cần SSH.

## T2.3–T2.5 (2026-11-26, AWS)

- **strace từ host không thấy lúc khởi động và runc.** Seccomp được áp *trước* `execve`, nên `runc:[2:INIT]` cần `execve`, `openat2`, `fstatfs`, `statx`… Phải chạy thêm container thử với `SCMP_ACT_LOG`: cách này bắt thêm 33/65 syscall.
- **Không có auditd thì log seccomp/AppArmor bị `printk_ratelimit` cắt** (10 dòng/5 giây). Tắt tạm trong lúc đo (`/proc/sys/kernel/printk_ratelimit=0`), nhớ khôi phục.
- **`clone3` phải trả ENOSYS, không phải EPERM.** glibc chỉ lùi về `clone` khi gặp ENOSYS.
- **`SECCOMP_FILTER_FLAG_LOG`** (trường `flags` trong profile Docker) giúp ERRNO vẫn có log `type=1326` để theo dõi khi chạy thật.
- **`docker run --env-file` không bỏ dấu nháy**, khác với `env_file` của compose.
- **Volume Docker mặc định cho exec.** Với `docker-default`, RCE có thể thả binary vào volume rồi chạy. Profile AppArmor riêng (chỉ cho exec python) chặn được.
- **Container → IP của chính host đi chain INPUT**, không qua `DOCKER-USER`. Rule egress cũ để container chạm được sshd quản trị 1022.
- **`sftp -b` tự bật BatchMode=yes.** Muốn đăng nhập bằng mật khẩu thì `-o BatchMode=no` phải đứng *trước* `-b`.
