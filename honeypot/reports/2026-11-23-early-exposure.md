# Báo cáo: dữ liệu tấn công giai đoạn "lộ sớm" (17/11 → 23/11/2026)

VM Azure (Ubuntu 24.04) bị lộ ra Internet ngay từ lúc tạo, do NSG mở cho Internet thay vì chỉ IP quản trị. Báo cáo này tổng hợp dữ liệu thật từ hai nguồn:

1. **sshd thật** ở cổng 22 (17/11 17:08 → 21/11 11:45, trước khi đổi cổng quản trị);
2. **Cowrie** chạy cấu hình mặc định ở cổng 22 (22/11 11:42 → 23/11 04:33, khoảng 17 giờ).

> IP của kẻ tấn công được che octet cuối (`x`). IP quản trị đã được loại khỏi mọi số liệu.
> Log gốc: `honeypot/reports/raw/2026-11-23/` (gitignore, có `SHA256SUMS`).

## 1. Thời gian tới lần tấn công đầu tiên

| Mục tiêu | Khởi động | Kết nối tấn công đầu tiên | Khoảng cách |
|---|---|---|---|
| VM có IP public | 17/11 17:04:47 (boot) | | |
| sshd thật | 17/11 17:08:26 | 17/11 17:08:29 | **3 giây** (chưa tới 4 phút sau khi boot). `ssh.service` được socket activation đánh thức *chính bởi kết nối của kẻ tấn công* |
| Cowrie | 22/11 11:42:19 | 22/11 11:44:47 | **khoảng 2,5 phút** |

## 2. sshd thật (cổng 22, khoảng 4 ngày)

| Chỉ số | Giá trị |
|---|---|
| `Failed password` | 24.825 |
| `Invalid user` | 14.802 |
| Thử đăng nhập root | 10.217 (root đã khóa, `PermitRootLogin no` từ T1.2) |
| IP tấn công khác nhau | 95 |
| Username khác nhau | 960 |
| **Đăng nhập thành công của kẻ tấn công** | **0** |

Top username: `admin`, `ubuntu`, `y2unix`, `user`, `deploy`, `test`, `user1`, `claude`, `postgres`.

Botnet `109.160.32.x`: ít nhất 12 IP, mỗi IP **đúng khoảng 2.094 lần**, cùng một kịch bản chạy song song.

## 3. Cowrie (cổng 22, khoảng 17 giờ, cấu hình mặc định)

| Chỉ số | Giá trị |
|---|---|
| Kết nối | **1.542** |
| IP khác nhau | **79** |
| Đăng nhập "thành công" | 1.417 |
| Đăng nhập bị từ chối | 8: **chỉ `root/123456` (5) và `root/root` (3)**. Đây là hai mật khẩu mà userdb mặc định của Cowrie *cố tình từ chối* |
| Phiên có gõ lệnh | khoảng 1.400 |
| Tổng số lệnh | 5.781 |
| **Mẫu malware thu được** | **1** |
| Yêu cầu SSH port forwarding | 3 (đều bị **Cowrie bỏ, không chuyển tiếp**) |

**Client SSH:** `SSH-2.0-Go` chiếm 1.441/1.542, tức là gần như toàn bộ là bot viết bằng Go. Còn lại có `Nmap`, `ZGrab` (máy quét khảo sát), và vài request HTTP hoặc RDP gửi nhầm cổng.

**Top mật khẩu:** `123456`, `123`, `1234`, `12345678`, `12345`, `root`, `1`, `password`, `123456789`, `admin`.

**Theo giờ:** đỉnh là **13:00–14:00 ngày 22/11, với 802 kết nối**, gần như toàn bộ từ một IP (`109.160.32.x`).

### 3.1. Ba nhóm hành vi

**a. Bot trinh sát `uname`.** `109.160.32.x` (cùng botnet đã dò sshd thật) mở **1.284 phiên**, mỗi phiên chỉ chạy `uname -s -v -n -r -m` rồi thoát. Bot thu thập kiến trúc và kernel để chọn payload phù hợp cho lần sau.

**b. Bot dò xem có phải honeypot không.** Đây là phát hiện thú vị nhất. Các IP `195.178.110.x`, `92.118.39.x`, `2.57.122.x` gửi hàng trăm lệnh **kiểm tra shell có phải thật không**:

| Lệnh dò | Kiểm tra điều gì |
|---|---|
| `v=outer; (v=inner; printf 'child=%s\n' "$v"); printf 'parent=%s\n' "$v"` | Subshell `( )` có cách ly biến không. Shell thật in `child=inner` rồi `parent=outer` |
| `printf '%s\n' 'a b;$()'` | Xử lý dấu nháy và ký tự đặc biệt có đúng không |
| `value=$((19+23)); if [ "$value" -eq 42 ]; then printf ... 'check_<hash>' ...` | Có tính được biểu thức số học không, kèm mã ngẫu nhiên để không bị "học vẹt" |
| `set -- 'check_<hash>_arg1' 'check_<hash>_arg2'; printf ...` | Tham số vị trí `$1`, `$2` có hoạt động không |
| `if IFS=' ' read -r _filter_pid _filter_rest < /proc/self/stat; ...` | Đọc `/proc/self/stat` và namespace, tức là kiểm tra có đang ở trong container hay sandbox không |

👉 Cowrie chỉ **giả lập** shell, nên các phép thử này có thể bị trả lời sai. Bot sẽ đánh dấu IP này là honeypot và không quay lại thả payload. Đây là dữ liệu tốt cho blog: **kẻ tấn công cũng chống honeypot.**

**c. Thả malware qua SFTP.** Một phiên duy nhất, từ `112.94.9.x` (ngày 22/11, 18:30–18:35):

```
login root/ubuntu               (thành công)
SFTP mkdir  ./.5585390832295344006         ← thư mục ẩn, tên ngẫu nhiên
SFTP write  ./.5585390832295344006/sshd    ← 925 lần WRITE trong khoảng 4 phút
exec        chmod +x ./.5585390832295344006/sshd; nohup ./.5585390832295344006/sshd &
```

- Tên **`sshd`** để giả làm SSH daemon thật, lẫn vào `ps`. Thư mục ẩn bắt đầu bằng `.`, `nohup ... &` để chạy nền và sống sót sau khi đăng xuất.
- **SHA-256:** `94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00`
- Cowrie lưu file vào `var/lib/cowrie/downloads/` **trong volume của container**. Đó là lý do `docker diff` trống: dữ liệu nằm trong volume chứ không ở lớp ghi được của container. File **không được chạy**; `chmod` và `nohup` chỉ được giả lập.
- 👉 **Việc của bạn:** tra hash này trên VirusTotal (chỉ dán hash, **không tải file về máy cá nhân**, theo README mục 10).

### 3.2. Port forwarding: VM có bị dùng làm proxy không?

- 3 yêu cầu `direct-tcp` từ `193.32.162.x` tới `ipv4.icanhazip.com:443`. Bot kiểm tra **"proxy này có ra Internet được không, và IP ra là gì"**.
- Cả 3 đều được ghi `discarded direct-tcp forward request`: **Cowrie không chuyển tiếp**.
- Kết hợp với số liệu sysstat (mạng ra tối đa khoảng 12 kB/s): **VM không bị dùng làm proxy.**
- Đáng chú ý: `193.32.162.x` cũng chính là IP **tấn công đầu tiên** vào sshd thật lúc 17:08:29 ngày 17/11.

## 4. Đánh giá ảnh hưởng tới host

Không thấy dấu hiệu host bị xâm nhập (chi tiết trong `notes/exposure-check-2026-11-23.md`):
- không có đăng nhập lạ, user lạ hay key lạ;
- CPU rảnh ≥ 86% mọi ngày (không có miner);
- mạng ra thấp;
- không có file lạ trong `/tmp`, `/dev/shm`;
- không có unit systemd lạ.

## 5. Bài học

1. **"Chỉ mở cho IP của tôi" phải được kiểm chứng**, không chỉ ghi trong kế hoạch. Một dòng `ufw.log` với 502 IP nguồn đã cho thấy NSG mở toang.
2. **Thời gian tới lần tấn công đầu tiên tính bằng giây.** Hardening phải xong *trước* khi máy có IP public, hoặc NSG phải đóng ngay từ đầu.
3. **Các lớp phòng thủ đã có tác dụng thật:** root khóa sẵn, `PermitRootLogin no`, tắt mật khẩu (T1.2), đổi cổng quản trị (T1.3). Cả 95 IP với 960 username đều thất bại.
4. **Kẻ tấn công kiểm tra honeypot một cách bài bản.** Muốn thu được payload thật thì cần tinh chỉnh Cowrie, hoặc chấp nhận giới hạn của giả lập.
5. **Docker bỏ qua UFW** (đã quan sát thật): Cowrie nhận traffic dù UFW không có rule 22.

## 6. Lệnh phân tích đã dùng

```bash
ME='<regex các IP quản trị>'
grep -vE "\[ssh,[0-9a-f]+,($ME)\]" cowrie-2026-11-23.log > c.log         # loại IP quản trị
grep -c 'New connection' c.log
grep 'New connection' c.log | sed -E 's/.*New connection: ([0-9.]+):.*/\1/' | sort -u | wc -l
grep 'login attempt' c.log | sed -E 's/.*login attempt \[(.*)\] (succeeded|failed).*/\1 \2/' | sort | uniq -c | sort -rn
grep -i 'Remote SSH version' c.log | sed -E 's/.*version: //' | sort | uniq -c | sort -rn
grep 'CMD:' c.log | sed -E 's/.*CMD: //' | sort | uniq -c | sort -rn
grep -E 'Uploaded file|Downloaded URL' c.log
grep -iE 'direct-tcp|forward' c.log
grep -F '<IP phiên SFTP>' c.log                                            # dựng lại toàn bộ phiên
```
