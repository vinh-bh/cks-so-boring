# Cheat sheet: Lynis

## Lynis là gì

**Lynis** là công cụ **audit bảo mật** mã nguồn mở của CISOfy, dùng cho Linux, macOS và BSD. Nó chạy ngay trên host, **chỉ đọc chứ không thay đổi gì**, rà khoảng vài trăm mục kiểm tra, rồi đưa ra:
- **Hardening index** (0–100): điểm tổng thể;
- **Warnings**: vấn đề nghiêm trọng, nên sửa ngay;
- **Suggestions**: gợi ý cải thiện, mỗi mục có mã test (ví dụ `SSH-7408`) và link giải thích.

Có thể hình dung nó như một **bài kiểm tra sức khỏe** cho host: không vá gì, chỉ chỉ ra chỗ yếu.

## Nó kiểm tra những gì

| Nhóm | Ví dụ | Liên quan task |
|---|---|---|
| Boot và kernel | GRUB password, sysctl (`kernel.randomize_va_space`, `net.ipv4.conf.*`), core dump | T1.5, T1.6 |
| Authentication | Chính sách mật khẩu, sudoers, PAM, user có UID 0 | T1.2 |
| SSH | `PermitRootLogin`, `MaxAuthTries`, `X11Forwarding`, `AllowUsers`... | T1.2 |
| Firewall | iptables/nftables có rule không | T1.4 |
| Service và port | Dịch vụ đang chạy, port đang nghe | T1.5 |
| Package | Package cũ, thiếu bản vá, có `unattended-upgrades` chưa | T1.5, T1.6 |
| Kernel module | `usb-storage`, filesystem hiếm, `dccp`/`sctp` | T1.5 |
| File permission | SUID, world-writable, quyền của file cấu hình | T1.5 |
| Logging và audit | `auditd`, syslog, logrotate | Giai đoạn 5 |
| Container | Docker daemon, cấu hình container | Giai đoạn 2 |
| Malware | Có rkhunter, ClamAV... không | |

## Cách dùng

```bash
sudo lynis audit system            # audit toàn bộ
sudo lynis show details SSH-7408   # giải thích một test cụ thể
```

| File | Nội dung |
|---|---|
| `/var/log/lynis.log` | Log chi tiết từng test |
| `/var/log/lynis-report.dat` | Kết quả dạng `key=value`, dễ `grep` và so sánh trước/sau |

```bash
# Lấy điểm, warning và suggestion để so sánh trước/sau
grep -E '^(hardening_index|warning|suggestion)' /var/log/lynis-report.dat
```

## Cách Lynis chạy

Lynis là **shell script thuần**, không cần agent hay daemon. Mỗi nhóm test là một file `include/tests_*` (`tests_ssh`, `tests_firewalls`, `tests_kernel`...). Muốn biết một test kiểm tra gì thì đọc thẳng code.

**Mã test theo nhóm:**

| Tiền tố | Nhóm |
|---|---|
| `AUTH-` | Xác thực, PAM, sudo |
| `SSH-` | SSH |
| `FIRE-` | Firewall |
| `KRNL-` | Kernel, sysctl |
| `PKGS-` | Package |
| `FILE-` / `HOME-` | Quyền file, thư mục |
| `NETW-` | Mạng |
| `CONT-` | Container |
| `USB-` / `STRG-` | USB, storage |
| `LOGG-` / `ACCT-` | Log, audit |

**Chế độ chạy:**

```bash
git clone --depth 1 https://github.com/CISOfy/lynis && cd lynis   # chạy thẳng, không cần cài
sudo ./lynis audit system             # đầy đủ, cần root
./lynis audit system --pentest        # không cần root, ít test hơn
sudo ./lynis audit system --quick     # không dừng chờ Enter
sudo ./lynis audit system --cronjob   # chạy định kỳ, không màu, không hỏi
```

**Profile (bỏ qua test có chủ đích):** tạo `custom.prf` cạnh `default.prf`:

```
skip-test=BOOT-5122     # GRUB password: không hợp với VM cloud
```

Chỉ skip khi đã quyết định có lý do và ghi lý do vào note. Skip test chỉ để tăng điểm là tự lừa mình.

**So sánh trước và sau:**

```bash
grep '^suggestion\[\]' lynis-mid.dat   | cut -d'|' -f1 | sort > mid.txt
grep '^suggestion\[\]' lynis-after.dat | cut -d'|' -f1 | sort > after.txt
diff mid.txt after.txt
```

## Cần hiểu đúng về Lynis

- **Điểm cao không có nghĩa là an toàn.** Lynis chỉ kiểm tra *cấu hình* theo checklist. Nó không biết container có cho kẻ tấn công thoát ra hay không.
- **Không cần làm theo mọi suggestion.** Một số gợi ý không hợp với cloud VM (ví dụ đặt mật khẩu GRUB) hoặc mâu thuẫn với mục tiêu honeypot. Với mỗi suggestion, hãy quyết định *làm hay bỏ qua, và vì sao*.
- **Dùng nó để đo tiến độ.** Chạy trước và sau để có số liệu cho báo cáo và blog.
- **Audit khác runtime detection:**
  - Lynis (audit) chụp *cấu hình* tại một thời điểm.
  - Tracee và Falco (runtime) theo dõi *hành vi* theo thời gian thực.
  - Dự án cần cả hai.
