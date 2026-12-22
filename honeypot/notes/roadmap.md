# Lộ trình dự án Honeypot

Chi tiết từng task nằm trong file `T<x.y>-*.md` cùng thư mục. Outline tổng thể: [../README.md](../README.md).

**Chú thích:** ✅ xong · 🔵 đang làm · 🟡 dở dang · ⚪ chưa làm

## Giai đoạn 0 và 1: Hardening host

| Task | Nội dung | Trạng thái | Còn treo |
|---|---|---|---|
| **T0.1** | VM Azure, SSH key, NSG, budget, Lynis đo lần đầu | 🟡 | Lynis giữa chừng: **66** ([lynis-mid-triage.md](lynis-mid-triage.md)). Còn: cảnh báo ngân sách, thử Serial Console, 4 câu hỏi |
| ~~T1.1~~ | User thường và sudo | Gộp vào T1.2 | Azure đã tạo sẵn `azureuser` |
| **T1.2** | SSH key-only, tắt root login, sudo có mật khẩu | ✅ (server) | Backlog: `X11Forwarding`, `MaxAuthTries`, `AllowUsers` |
| **T1.3** | Đổi cổng SSH quản trị sang **1022** (`ssh.socket`) | ✅ | Câu 6: cổng 1022 vẫn còn sau reboot ngày 2026-11-22, cần giải thích vì sao. Thử Serial Console. `~/.ssh/config` chưa có `Port 1022` |
| **T1.4** | UFW: deny incoming, chỉ mở 1022 | ✅ | Câu 5 (Docker bỏ qua UFW), làm trước T2.5 |
| **T1.5** | Thu hẹp bề mặt tấn công: port, service, package, kernel module, SUID, user | 🔵 | Phần 1–2 ✅, phần 3 gần xong (667 → 603 package), phần 4 ✅ (đã reboot, kernel 1020). Còn: snapd/lvm2, motd-news, phần 6, các câu hỏi. Phần 5 (SUID) ⏸️ hoãn tới trước giai đoạn 6 |
| **T1.6** | `unattended-upgrades`, múi giờ UTC, **Lynis đo lần sau**, so sánh với lần đầu | ⚪ | |
| **T1.7** | Đóng gói hardening thành script trong `01-host-hardening/`, commit, xóa file `ssh` | ⚪ | |

**Lưu ý về Lynis:** host đã hardening một phần trước khi đo lần đầu. Hai cách:
- **A.** Chạy ngay và ghi rõ là điểm *giữa chừng* (sau T1.2–T1.4).
- **B.** Tạm tạo VM mới từ cùng image để lấy điểm gốc thật, rồi xóa VM đó.

## Giai đoạn 2: Cowrie trong container khóa chặt

**Điều kiện bắt đầu:** (đổi ngày 2026-11-22) bắt đầu giai đoạn 2 luôn. Phần còn lại của T1.5 (snapd/lvm2, motd-news, phần 5–6), cùng T1.6 và T1.7, chuyển vào **checklist trước giai đoạn 6**. Phải trả lời câu 5 của T1.4 trước T2.5. Trong suốt giai đoạn 2, NSG chỉ mở cổng 22 cho IP của bạn.

**Tài liệu học Linux bài bản (ngoài dự án):**
- *How Linux Works* (Brian Ward, bản 3);
- OverTheWire **Bandit** (level 0–20);
- TryHackMe *Linux Fundamentals 1–3* và *Linux PrivEsc*;
- đọc sâu thêm: *OSTEP*.

| Task | Nội dung | Học được (CKS) | Trạng thái |
|---|---|---|---|
| **T2.0** Cài Docker an toàn ([note](T2.0-docker.md)) | Cài từ repo chính thức. Hardening `daemon.json`: `no-new-privileges`, `icc: false`, `userns-remap`, giới hạn log, `live-restore`. Có cho `azureuser` vào group `docker` không? | Group `docker` tương đương root; daemon hardening | ✅ Docker 29.10, script `02-cowrie/install-docker.sh` |
| **T2.1** Cowrie "trần" ([note](T2.1-cowrie-baseline.md)) | `docker compose`, 22 → 2222, SSH vào thử, đọc log JSON, hiểu `cowrie.cfg`, userdb, fake filesystem, downloads. **Ghi điểm xuất phát:** user, capability (`CapEff` + `capsh --decode`), mount | Container mặc định "hở" tới mức nào | 🔵 |
| **T2.2** Khóa container ([note](T2.2-cowrie-lockdown.md)) | Non-root, `--read-only` kèm tmpfs/volume, `--cap-drop=ALL`, `no-new-privileges`, `--memory`, `--cpus`, `--pids-limit`, ulimits. Thêm **từng cờ một**, ghi lại cờ nào làm Cowrie hỏng và cách sửa | Linux Capabilities, Least Privilege | ✅ mentor triển khai trên AWS 25/11 ([note](cowrie-aws-deploy-2026-11-25.md)); câu hỏi 1–6 chờ bạn trả lời |
| **T2.3** Seccomp ([note](T2.3-seccomp.md)) | Ghi nhận syscall (strace hoặc Tracee), bắt đầu bằng `SCMP_ACT_LOG`, viết allowlist, chuyển sang `SCMP_ACT_ERRNO`. So sánh với profile mặc định của Docker | Linux Syscalls, seccomp | ✅ mentor làm 26/11: allowlist 101 syscall (mặc định 308), ERRNO + FLAG_LOG; theo dõi 24h tới 27/11 |
| **T2.4** AppArmor ([note](T2.4-apparmor.md)) | Profile cho Cowrie: complain → đọc log audit → chỉnh → enforce. Chặn mount, ghi `/proc` và `/sys`, đọc file nhạy cảm | AppArmor, Creating Profiles | ✅ mentor làm 26/11: profile `cowrie` enforce; chặn exec binary thả vào volume var |
| **T2.5** Mạng và egress ([note](T2.5-egress.md)) | Mạng Docker riêng. `DOCKER-USER`: chặn `169.254.169.254` và `168.63.129.16`, kiểm soát chiều ra. Rule phải bền khi Docker restart | Minimize external access, iptables chain | ✅ mentor làm 26/11: allowlist (DNS 2 resolver, TCP 30/phút, chặn SMTP/UDP/IPv6), **chặn container → host** (lỗ cũ: chạm được sshd 1022); bền qua restart docker/ufw reload/reboot. Còn: IMDS hop limit 1 |
| **T2.7** Backend gVisor + Cowrie proxy mode | Cowrie chuyển phiên sang một container Ubuntu có sshd thật, chạy `runtime: runsc` (gVisor), trên mạng Docker `internal: true` (không egress), tự dựng lại sau mỗi N phút. **Điều kiện:** xong T2.2, T2.5 và có Falco cơ bản. Lưu ý: gVisor cũng nhận diện được; không có egress thì payload tải bằng `wget` sẽ thất bại (SFTP/SCP vẫn thu được) | Sandboxed containers, `RuntimeClass` | ⚪ (thí nghiệm C) |
| **T2.6** Kiểm thử giai đoạn 2 | Một phần kịch bản ở mục 6 README: `wget`, `/etc/shadow`, `mount`, `unshare`, fork bomb, egress, IMDS. Snapshot | Bằng chứng cho `ATTACKS.md` | ⚪ |

**Câu hỏi lớn cho T2.5:** Cowrie tải thật file mà kẻ tấn công `wget`, đó là nguồn mẫu malware và hash cho báo cáo. Chặn hết egress thì mất luôn phần này. Bạn chọn:
- chặn hết, chấp nhận không có mẫu malware;
- chỉ mở HTTP/HTTPS, có giới hạn tốc độ, vẫn chặn IMDS và WireServer;
- hay cách khác?

Ghi lại quyết định và lý do.

→ **Quyết định 26/11:** allowlist hẹp + rate limit, vẫn tải mẫu malware. Port forwarding của Cowrie là giả (không ra mạng). Chi tiết: [T2.5-egress.md](T2.5-egress.md#quyết-định-cho-câu-hỏi-lớn-của-roadmap).

## Giai đoạn 3 đến 7

Sẽ chia nhỏ khi tới nơi. Xem README mục 4.

| Giai đoạn | Nội dung |
|---|---|
| 3 | Phát hiện: **Tracee + Falco** song song (Falco sát đề thi CKS), so sánh hai công cụ |
| 4 | Phản ứng tự động: cảnh báo, lưu bằng chứng, kill và dựng lại container sạch |
| 5 | Loki + Grafana, đẩy log ra ngoài, logrotate |
| 6 | Checklist, snapshot, mở cổng 22 ra Internet, thu dữ liệu 2–4 tuần. **Trước khi mở:** T1.5 còn lại (snapd/lvm2, motd-news, phần 5 SUID, phần 6 user), T1.6 (unattended-upgrades, sysctl, backlog SSH, Lynis lần sau), T1.7 (đóng gói script, commit) |
| 7 | Phân tích, `ATTACKS.md`, báo cáo và blog |

## Ý tưởng mở rộng

- **Chống bot dò honeypot** (thấy trong log ngày 23/11: subshell, `$((19+23))`, `set --`, `/proc/self/stat`):
  - ✅ **Mức 1 (xong 25/11, [note](cowrie-aws-deploy-2026-11-25.md)):** persona Ubuntu 24.04 EC2 sao chép từ host thật. Kế hoạch ban đầu: đổi dấu vết mặc định trong `cowrie.cfg` (hostname, banner SSH, kernel/`uname`), tạo lại filesystem giả bằng `createfs`, sửa `honeyfs/` (`/etc/passwd`, `os-release`, `cpuinfo`, `meminfo`) cho giống Ubuntu 24.04 trên Azure.
  - **Thí nghiệm:** chạy các lệnh dò của bot trong Cowrie và trên bash thật, so sánh output.
  - **Mức 2, sau giai đoạn 2–3:** **proxy mode** của Cowrie chuyển phiên sang một máy "hy sinh" có shell thật, cách ly bằng gVisor/Kata, không egress, không IMDS, Tracee/Falco giám sát, tự dựng lại sạch sau mỗi phiên.

- **Cilium host firewall** (khi chuyển sang Kubernetes): viết lại UFW và `DOCKER-USER` thành `CiliumClusterwideNetworkPolicy`/`CiliumNetworkPolicy`, rồi so sánh với iptables. Trong CKS: luyện `CiliumNetworkPolicy` (L3/L4/L7, FQDN) và mã hóa pod-to-pod; host firewall là phần đọc thêm.

## Tài liệu tham khảo

| File | Nội dung |
|---|---|
| [../reports/2026-11-23-early-exposure.md](../reports/2026-11-23-early-exposure.md) | 📊 **Báo cáo dữ liệu tấn công thật**: sshd (73k lần thử) + Cowrie 17h (1.542 kết nối, 1 mẫu malware, bot dò honeypot) |
| [exposure-check-2026-11-23.md](exposure-check-2026-11-23.md) | ⚠️ **Kiểm tra tấn công trước hardening:** 73k lần thử, 95 IP, NSG đang mở cho Internet |
| [lessons-learned.md](lessons-learned.md) | **Tổng hợp kinh nghiệm** quan trọng từ T0.1 đến T2.0 |
| [cheatsheet-ufw.md](cheatsheet-ufw.md) | UFW: chain, file cấu hình, deny và reject, bẫy với Docker |
| [cheatsheet-lynis.md](cheatsheet-lynis.md) | Lynis: cách chạy, mã test, `custom.prf`, so sánh trước/sau |
| [cheatsheet-kernel-modules.md](cheatsheet-kernel-modules.md) | Kernel module: autoload, các tầng chặn, lệnh, bẫy trên Azure |
| [cheatsheet-suid-capabilities.md](cheatsheet-suid-capabilities.md) | Quyền file, RUID/EUID, SUID/SGID/sticky, capabilities, `nosuid`, `no-new-privileges` |
| [lynis-mid-triage.md](lynis-mid-triage.md) | Kết quả Lynis giữa chừng (66) và phân loại 41 suggestion |
| [obsolete-package.md](obsolete-package.md) | Log thao tác gỡ package (T1.5 phần 3) |

## ⚠️ 2026-11-25: chuyển sang AWS

VM Azure bị lỗi, đã dựng lại trên **AWS EC2** (t3.small). Hardening T1.2–T1.5 được tái tạo bằng script [../01-host-hardening/bootstrap-host.sh](../01-host-hardening/bootstrap-host.sh). Chi tiết và các bước tiếp theo: [rebuild-aws-2026-11-25.md](rebuild-aws-2026-11-25.md). Thí nghiệm A **kết thúc sớm** (dữ liệu tới 23/11 04:45 đã lưu).

## Thí nghiệm đang chạy

- **A (23/11 → 30/11):** Cowrie mặc định ra Internet + 3 lan can (giới hạn tài nguyên, chặn IMDS ở `DOCKER-USER`, theo dõi đĩa). Chi tiết: [T2.1-cowrie-baseline.md](T2.1-cowrie-baseline.md#thí-nghiệm-a-cowrie-trần--3-lan-can-từ-2026-11-23-tới-2026-11-30).
- **B (từ 25/11 07:01 UTC, AWS):** Cowrie đã khóa + persona chống fingerprint + egress đã lọc. So sánh A/B cho blog. Chi tiết: [cowrie-aws-deploy-2026-11-25.md](cowrie-aws-deploy-2026-11-25.md).
- **C (sau T2.7):** Cowrie proxy sang backend gVisor (shell thật, không egress).

## TODO xuyên suốt

- [x] **NSG đang mở cho Internet**: quyết định ngày 23/11 là chấp nhận, làm thí nghiệm A tới 30/11 (có lan can)
- [ ] 🔴 Xác nhận 4 IP đăng nhập thành công là của bạn; lưu log Cowrie và auth.log làm bằng chứng
- [ ] Kiểm tra VM không có managed identity

- [ ] Xóa file `ssh` ở gốc repo (chứa mật khẩu), hoặc ít nhất thêm vào `.gitignore`
- [ ] Bật MFA cho tài khoản Azure (Run Command cho phép ai chiếm được tài khoản có root trên VM)
- [ ] Ôn chain iptables (PREROUTING → INPUT/FORWARD → POSTROUTING), viết `cheatsheet-iptables.md`

## Dashboard công khai (2026-11-27)

T5.1 ✅ "SSH Trap", dashboard public qua Cloudflare Tunnel, chạy trên chính VM, container riêng không có egress, đọc log read-only. Chi tiết: [T5.1-dashboard.md](T5.1-dashboard.md). Còn: chuyển sang named tunnel cùng tên miền.

## 🏁 Khép dự án (2026-12-22)

Thí nghiệm B kết thúc sau 27 ngày, VM AWS bị xóa. Báo cáo tổng kết: [../reports/2026-12-22-final-report.md](../reports/2026-12-22-final-report.md). Log đã lưu ở `reports/raw/2026-12-22-final/` (không commit). Chưa làm: T2.6+, thí nghiệm C (backend shell thật trong gVisor), giai đoạn 3–7.
