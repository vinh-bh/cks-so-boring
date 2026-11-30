# Outline dự án Honeypot gia cố (Cowrie + Tracee + Falco)

*Mục tiêu: áp dụng kiến thức CKS mục 1 (host hardening, syscall, seccomp, AppArmor, capabilities) và phần Runtime Security (Falco) vào một hệ thống có dữ liệu tấn công thật.*

## 1. Mục tiêu và phạm vi

**Mục tiêu**

- Dựng honeypot SSH (Cowrie) trên VPS Azure, thu dữ liệu tấn công thật trong 2–4 tuần.
- Gia cố host và container bằng các kỹ thuật đã học: Least Privilege, SSH Hardening, UFW, seccomp, AppArmor, drop capabilities.
- Phát hiện hành vi nguy hiểm bằng Tracee và Falco chạy song song, rồi tự động phản ứng (cảnh báo, kill, dựng lại container sạch).
- So sánh Tracee và Falco trên cùng dữ liệu tấn công thật.
- Xuất báo cáo/blog có số liệu thật.

**Ngoài phạm vi (làm sau)**

- Kubernetes, T-Pot, Kata/gVisor (thuộc dự án mục 2).

## 2. Kiến trúc tổng quan

- **VPS:** Azure, Ubuntu 24.04 LTS, 2 vCPU / 4 GB RAM / 40–60 GB SSD, IP public static.
- **Luồng dữ liệu:** Kẻ tấn công → cổng 22 của host → Docker (Cowrie, cổng 2222 trong container) → log JSON → Tracee + Falco (eBPF) → script phản ứng → Telegram/Slack; log đẩy về Loki + Grafana.
- **Quản trị:** SSH thật ở cổng cao tự chọn (hoặc chỉ qua WireGuard UDP 51820), chỉ dùng SSH key.
- **Dashboard:** Grafana + Loki, truy cập qua SSH tunnel, không mở ra internet.

## 3. Bản đồ kiến thức khóa học

| Hạng mục | Bài học liên quan |
| --- | --- |
| User thường, sudo có mật khẩu, tắt root login | Least Privilege, Privilege Escalation |
| SSH key-only, đổi cổng quản trị | SSH Hardening, Limiting Node Access |
| UFW + chuỗi DOCKER-USER, chặn egress | UFW Basics, Minimize external access |
| Rà port, tắt service thừa | Identify and Disable Open Ports |
| Gỡ package thừa, blacklist kernel module | Obsolete Packages, Restrict Kernel Modules |
| Ghi nhận syscall, tạo seccomp allowlist | Linux Syscalls, Tracee, seccomp |
| AppArmor profile cho container | AppArmor, Creating Profiles |
| Drop ALL capabilities, no-new-privileges | Linux Capabilities |
| Viết và chỉnh rule Falco, đổi output, tìm container vi phạm | Falco, Runtime Security (Monitoring, Logging and Runtime Security) |

## 4. Lộ trình theo giai đoạn (khoảng 5–6 tuần)

### Giai đoạn 0: Chuẩn bị (vài ngày)

- Tạo SSH key ed25519 có passphrase; (tùy chọn) cài WireGuard trên máy bạn.
- Đọc điều khoản Azure về honeypot; đặt cảnh báo ngân sách.
- Tạo VM Azure: dùng resource group riêng, chỉ đăng nhập bằng SSH key, không gán managed identity, IP public static.
- NSG: chỉ cho phép IP của bạn vào cổng 22. Không mở port nào khác ra Internet cho tới giai đoạn 6.
- Chụp snapshot đĩa OS ngay sau khi tạo (`clean-install`) để rollback khi cấu hình hỏng.
- Khi không làm thì deallocate VM để tiết kiệm chi phí. IP static vẫn được giữ.

### Giai đoạn 1: Hardening host (tuần 1)

- Tạo user thường, sudo yêu cầu mật khẩu mạnh (lưu trong password manager).
- `sshd_config`: tắt root login, tắt mật khẩu, đổi sang cổng quản trị mới; kiểm thử bằng phiên SSH thứ hai.
  - Thứ tự an toàn: mở cổng mới trên NSG và UFW → đổi sshd → thử đăng nhập bằng phiên mới → rồi mới đóng 22. Nếu bị khóa ngoài, dùng Azure Serial Console hoặc Run Command để vào lại.
- UFW: default deny incoming; mở cổng quản trị (và 22 cho honeypot sau này). Luôn đồng bộ với NSG.
- Rà `ss -tulpn`, gỡ package/service thừa, blacklist kernel module không dùng, rà SUID.
- Bật `unattended-upgrades`, múi giờ UTC, chạy Lynis ghi điểm trước/sau.

### Giai đoạn 2: Cowrie trong container khóa chặt (tuần 2)

- Chạy Cowrie bằng Docker, ánh xạ cổng 22 → 2222.
- Container: user non-root, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, giới hạn `--memory` và `--cpus`.
- Ghi nhận syscall của Cowrie (strace/Tracee), viết seccomp profile allowlist, thử và chỉnh.
- Viết AppArmor profile: chạy complain mode rồi chuyển enforce.
- Network: mạng Docker riêng, chặn egress qua DOCKER-USER, chặn 169.254.169.254.

### Giai đoạn 3: Phát hiện bằng Tracee và Falco (tuần 3)

- **Tracee:** chỉ bật các sự kiện cần thiết (execve, ptrace, mount, connect, ghi file, tải file).
- **Falco:** cài bằng driver eBPF (modern_ebpf). Hiểu cấu trúc rule (`rule`, `condition`, `output`, `priority`, `macro`, `list`). Ghi đè rule trong `falco_rules.local.yaml`, không sửa `falco_rules.yaml`.
- Viết rule cho hành vi đáng ngờ trên cả hai công cụ: tải malware, đào coin, thử leo quyền, shell trong container, đọc file nhạy cảm.
- Chỉnh output Falco để có thông tin container (`container.id`, `container.name`, `proc.cmdline`), luyện sát đề thi CKS.
- Chuẩn hóa log JSON của cả hai để dễ gửi và phân tích.
- So sánh hai công cụ: độ phủ, false positive, tài nguyên dùng, độ dễ viết rule.

### Giai đoạn 4: Phản ứng tự động (tuần 3–4)

- Script/webhook nhận cảnh báo từ Tracee và Falco (Falcosidekick hoặc `program_output`/`http_output`).
- Hành động: gửi Telegram/Slack, lưu bằng chứng (log, hash file), kill container, dựng lại container sạch, ban IP bằng UFW khi cần.
- Không áp `fail2ban` lên cổng 22 của honeypot; chỉ áp lên cổng SSH quản trị.

### Giai đoạn 5: Dashboard và lưu log (tuần 4)

- Loki + Grafana: top IP, quốc gia, mật khẩu thử, lệnh gõ, thời gian giữa các lần tấn công.
- Đẩy log ra ngoài định kỳ (về máy bạn hoặc kho lưu trữ); `logrotate`, cảnh báo đĩa trên 80%.

### Giai đoạn 6: Mở ra internet và thu thập (tuần 5–6+)

- Chạy checklist ở mục 7, snapshot VM sạch, rồi mở cổng 22.
- Để chạy 2–4 tuần, theo dõi hàng ngày trong tuần đầu, điều chỉnh rule.

### Giai đoạn 7: Phân tích và báo cáo

- Tổng hợp số liệu, phân loại hành vi, phân tích hash malware (VirusTotal, không chạy trên máy cá nhân).
- Viết báo cáo/blog và `ATTACKS.md`.

## 5. Kế hoạch cổng mạng

| Cổng | Dùng cho | Mở cho |
| --- | --- | --- |
| 22/TCP | Honeypot Cowrie | Chỉ IP của bạn trong giai đoạn 0–5; Internet từ giai đoạn 6 |
| Cổng cao tự chọn/TCP | SSH quản trị | Chỉ IP của bạn (nếu có thể) |
| 51820/UDP (tùy chọn) | WireGuard quản trị | Internet (chỉ khóa hợp lệ) |
| 23, 80, 443 (tùy chọn) | Telnet/web honeypot | Internet, làm sau |

**⚠️ Bài học từ VM đầu tiên (17/11):** lúc tạo VM trên Azure portal, mục "Public inbound ports → Allow selected ports → SSH (22)" tạo rule với **Source = Any**, và lần tấn công đầu tiên tới sau **3 giây**. Chọn **"None"**, rồi tự thêm rule NSG với Source là IP hoặc dải IP của bạn. Kiểm chứng từ một mạng khác: cổng phải *timeout*.

Grafana, Loki, Tracee, Falco: không mở ra ngoài. Cần mở đồng thời trên cả UFW và NSG của Azure. Nhớ: cổng publish của Docker bỏ qua UFW, phải kiểm soát bằng DOCKER-USER.

## 6. Kịch bản kiểm thử (trước khi mở thật)

Chạy từ máy Kali hoặc máy của bạn, tấn công VM Azure qua Internet. NSG chỉ cho phép IP của bạn. Lưu ý: chỉ quét VM của chính bạn; Azure cho phép pentest tài nguyên của mình, nhưng không cho phép DoS.

- [ ] `hydra` dò mật khẩu SSH vào Cowrie: log được ghi, cảnh báo đúng.
- [ ] `nmap` quét port: chỉ thấy cổng dự kiến.
- [ ] Trong Cowrie: `wget` file lạ, đọc `/etc/shadow`, thử `mount`, `ptrace`, `unshare`: bị chặn và được ghi nhận.
- [ ] Fork bomb/ăn RAM: bị giới hạn bởi `--memory`, `--cpus`, PID limit.
- [ ] Container thử kết nối ra ngoài và tới 169.254.169.254: thất bại.
- [ ] Tracee và Falco phát hiện đúng, script phản ứng chạy đúng, container tự dựng lại sạch.

## 7. Checklist trước khi mở cổng 22

1. SSH quản trị cổng mới đăng nhập được từ bên ngoài.
2. Cowrie chạy, không thấy file thật của host.
3. Luật chặn egress hoạt động (thử `curl` trong container).
4. Log được ghi và gửi đi đúng chỗ.
5. Đã có snapshot VM sạch và cảnh báo ngân sách.
6. VM không gán managed identity, không chứa credential thật.

## 8. Cấu trúc repo gợi ý

```
honeypot/
  01-host-hardening/   # script/Ansible: ssh, ufw, kernel module, audit
  02-cowrie/           # docker-compose, cowrie.cfg, seccomp, apparmor
  03-detection/        # tracee/ và falco/: cấu hình và rule phát hiện
  04-responder/        # script phản ứng tự động
  05-dashboard/        # Loki, Grafana, dashboard JSON
  attacks/             # kịch bản kiểm thử + ATTACKS.md
  reports/             # số liệu, báo cáo, blog
  README.md
```

## 9. Sản phẩm bàn giao

- Repo đầy đủ, dựng lại được từ đầu bằng script.
- Báo cáo Lynis trước/sau hardening.
- `ATTACKS.md`: mỗi kịch bản có bằng chứng trước/sau.
- Báo cáo số liệu thật: thời gian đến lần tấn công đầu tiên, top IP/quốc gia, top mật khẩu, lệnh phổ biến, hash malware.
- Bảng so sánh Tracee và Falco trên cùng dữ liệu.
- Một bài blog tổng kết.

## 10. Rủi ro và lưu ý

- Chặn egress của container, chặn endpoint metadata Azure (169.254.169.254).
- Không để dữ liệu hay khóa thật trên VPS; coi máy là sẽ bị phá.
- Không chạy malware thu được trên máy cá nhân; chỉ lưu hash và log.
- Kiểm tra điều khoản Azure về honeypot; che bớt IP khi công bố.
- Theo dõi chi phí (IP static, đĩa, snapshot, băng thông egress).
- Không có môi trường local để thử trước, nên mọi thay đổi rủi ro (sshd, UFW, seccomp, AppArmor) phải có snapshot trước khi làm và có đường vào dự phòng (Serial Console).

## 11. Mở rộng sau này

- Web/Telnet honeypot, thử T-Pot trên VM local 8 GB để so sánh.
- Đưa honeypot vào Kubernetes như một tenant sandbox (gVisor, Cilium, NetworkPolicy), nối với dự án mục 2.
  - Viết lại rule UFW và `DOCKER-USER` thành **Cilium host firewall** (`CiliumClusterwideNetworkPolicy` có `nodeSelector`) và `CiliumNetworkPolicy` (chặn IMDS, egress theo FQDN). So sánh iptables với eBPF.
- Thêm Tetragon để so sánh với Tracee và Falco.
- osquery (standalone, sau đó là FleetDM ở máy riêng) để kiểm tra trạng thái host liên tục.