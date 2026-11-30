# Lynis lần 1 (giữa chừng, sau T1.2–T1.4)

**Ngày:** 2026-11-22 · **Lynis** 3.1.8 · **Kernel** 7.0.0-1017-azure

| Hardening index | Tests | Warnings | Suggestions |
|---|---|---|---|
| **66** | 269 | 2 | 41 |

> Việc cần làm: lưu `/var/log/lynis-report.dat` vào `honeypot/reports/lynis-mid.dat` để so sánh ở T1.6.

## Warnings

| Mã | Nội dung | Đánh giá | Hành động |
|---|---|---|---|
| KRNL-5830 | Cần reboot | Thật. Kernel đã được cập nhật nhưng chưa boot vào | Gộp vào lần reboot cuối T1.5 |
| PKGS-7388 | Không thấy security repository | **False positive**. Ubuntu 24.04 dùng định dạng deb822 (`/etc/apt/sources.list.d/ubuntu.sources`) và Azure dùng mirror `azure.archive.ubuntu.com`, trong đó **có `noble-security`** (đã kiểm tra). Lynis tìm chuỗi `security.ubuntu.com` nên không nhận ra | `skip-test=PKGS-7388` trong `custom.prf`, ghi lý do |

## Phân loại 41 suggestion

### ✅ Làm: đã có trong kế hoạch, Lynis xác nhận lại

| Mã | Nội dung | Task |
|---|---|---|
| NETW-3200 ×4 | `dccp`, `sctp`, `rds`, `tipc` | T1.5 phần 4 |
| USB-1000 | `usb-storage` | T1.5 phần 4 |
| KRNL-5820 | Tắt core dump | T1.5 (đi cùng câu hỏi apport). `core_pattern` hiện đang pipe vào `/usr/share/apport/apport` |
| SSH-7408: `X11Forwarding`, `MaxAuthTries`, `AllowAgentForwarding`, `LogLevel VERBOSE` | Backlog của T1.2 | T1.6. `LogLevel VERBOSE` ghi lại fingerprint của key mỗi lần đăng nhập, hữu ích khi điều tra |
| KRNL-6000 (sysctl) | Xem bảng bên dưới | T1.6 |
| FILE-7524 | Quyền `/etc/crontab`, `/etc/cron.*`, `sshd_config` | T1.6 (chỉ cần `chmod`, nhanh) |
| AUTH-9328 | `UMASK 027` trong `/etc/login.defs` | T1.6 |
| FIRE-4513 | Rule iptables không dùng | T1.4: còn sót `allow 22`, `allow 80` |
| LOGG-2190 | File đã xóa nhưng vẫn đang mở | Thường hết sau reboot. Kiểm tra lại sau đó |
| LOGG-2154 | Gửi log ra máy ngoài | Giai đoạn 5 (Loki) |
| TOOL-5002 | Công cụ tự động hóa | T1.7 (script hoặc Ansible) |

### 🟡 Cân nhắc: bạn tự quyết

| Mã | Nội dung | Câu hỏi cho bạn |
|---|---|---|
| SSH-7408: `AllowTcpForwarding` | Lynis gợi ý `no` | ⚠️ Giai đoạn 5 cần SSH tunnel để vào Grafana. Giá trị nào vừa cho tunnel tới localhost vừa chặn kiểu còn lại? (`man sshd_config`) |
| SSH-7408: `ClientAliveCountMax`, `MaxSessions`, `TCPKeepAlive` | Tinh chỉnh phiên | Có ảnh hưởng tới tunnel và multiplexing của bạn không? |
| ACCT-9628 | `auditd` | Đã có Tracee và Falco, có cần thêm auditd không? Đánh đổi: thêm một nguồn log điều tra, nhưng tốn tài nguyên và trùng chức năng |
| FINT-4350 | File integrity (AIDE) | Có giá trị với honeypot: phát hiện file trên **host** bị sửa nếu kẻ tấn công thoát khỏi container. Có thể để giai đoạn 5 |
| PKGS-7370 | `debsums` | Rẻ. Sau sự cố, dùng để kiểm tra binary của package có bị thay không |
| FILE-6310 ×3 | Tách `/home`, `/tmp`, `/var` ra partition riêng | Image cloud chỉ có một đĩa. Nhưng **gắn data disk riêng cho `/var/lib/docker` và log honeypot** thì đáng làm: log đầy đĩa sẽ không làm sập OS. Để giai đoạn 2 |
| BOOT-5264 | Hardening service bằng systemd sandboxing | Không đụng vào unit của distro. **Áp dụng cho unit bạn tự viết** (responder ở giai đoạn 4) |

### ❌ Bỏ qua, có lý do (ghi vào `custom.prf`)

| Mã | Nội dung | Lý do bỏ qua |
|---|---|---|
| BOOT-5122 | Mật khẩu GRUB | VM cloud không có console vật lý. Mật khẩu GRUB còn cản trở việc cứu hộ qua Serial Console |
| AUTH-9230, 9262, 9282, 9286 | Chính sách mật khẩu (hashing rounds, độ mạnh, hạn dùng, tuổi tối thiểu/tối đa) | Chỉ có một user, đăng nhập bằng key, mật khẩu sudo sinh ngẫu nhiên và lưu trong password manager. Ép đổi mật khẩu định kỳ không tăng bảo mật (NIST 800-63B) |
| NAME-4028, NAME-4404 | Domain DNS, FQDN trong `/etc/hosts` | Không ảnh hưởng tới bảo mật trên Azure |
| PKGS-7394 | `apt-show-versions` | `unattended-upgrades` và `apt list --upgradable` đã đủ |
| ACCT-9622 | Process accounting | Tracee và Falco đã ghi `execve` chi tiết hơn |
| HRDN-7230 | Malware scanner trên host | Phân tích mẫu malware bằng hash và VirusTotal, không quét trên host |
| BANN-7126, 7130 | Legal banner | Tùy chọn, giá trị thấp. Làm thì chỉ làm cho SSH quản trị |

## Sysctl khác profile (KRNL-6000), để làm ở T1.6

| Key | Hiện tại vs. kỳ vọng | Ghi chú |
|---|---|---|
| `fs.suid_dumpable` | ≠ 0 | Đi cùng việc tắt core dump |
| `kernel.core_uses_pid` | ≠ 1 | Như trên |
| `fs.protected_fifos` | ≠ 2 | An toàn khi đặt |
| `kernel.kptr_restrict` | ≠ 2 | An toàn. Ẩn địa chỉ kernel, gây khó cho exploit |
| `kernel.sysrq` | ≠ 0 | Cân nhắc: Serial Console của Azure dùng được SysRq để cứu hộ |
| `kernel.unprivileged_bpf_disabled` | Ubuntu đặt 2, Lynis muốn 1 | Cả hai giá trị đều chặn user thường. 2 nghĩa là admin còn đổi lại được. Tracee và Falco chạy bằng root nên không bị ảnh hưởng |
| `net.core.bpf_jit_harden` | ≠ 2 | Thử với Tracee và Falco ở giai đoạn 3 xem có ảnh hưởng hiệu năng không |
| `kernel.modules_disabled` | ≠ 1 | Câu 7 của T1.5. **Không đặt** ở giai đoạn này: Tracee và Falco có thể cần nạp module |
| `net.ipv4.conf.*.log_martians` | ≠ 1 | An toàn. Ghi log gói tin có địa chỉ nguồn bất thường |
| `net.ipv4.conf.all.rp_filter` | ≠ 1 | Thử cẩn thận vì có thể ảnh hưởng mạng Docker |
| `net.ipv4.conf.all.send_redirects`, `default.accept_source_route` | ≠ 0 | An toàn |

⚠️ **Dự đoán trước:** khi cài Docker ở giai đoạn 2, `net.ipv4.conf.all.forwarding` sẽ thành `1`, và Lynis sẽ báo khác profile. Điều này là **cố ý**: Docker cần forwarding. Khi đó skip test đó và ghi lý do.

## Phát hiện thêm từ `systemd-analyze security`

- **`open-vm-tools` và `vgauth`**: đây là công cụ cho **VMware**, mà VM chạy trên Hyper-V (Azure). Đã kiểm tra là package đang được cài. Thêm vào danh sách gỡ ở T1.5 phần 3.
- `hv-fcopy-daemon`, `hv-vss-daemon`: dịch vụ Hyper-V, giữ lại.
- AppArmor: **39 process chưa có profile**. Giai đoạn 2 sẽ viết profile cho Cowrie.
