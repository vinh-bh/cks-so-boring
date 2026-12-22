# Báo cáo tổng kết honeypot SSH: 25/11 → 22/12/2026

**Trạng thái:** dự án khép lại ngày 22/12/2026, VM AWS sẽ bị xóa sau báo cáo này.
**Phạm vi số liệu:** toàn bộ log Cowrie trên AWS (thí nghiệm B), từ 25/11 07:21 đến 22/12 08:25 UTC, tức khoảng 27 ngày. Đã loại IP test của mình (`172.30.99.1`). IP của attacker trong phần chữ được che dạng `x.x`; ảnh chụp dashboard giữ nguyên IP.
**Báo cáo trước:** [2026-11-23-early-exposure.md](2026-11-23-early-exposure.md) (thí nghiệm A trên Azure), [2026-11-29-deep-attackers.md](2026-11-29-deep-attackers.md) (worm "sshd" và lý do bot dừng sau khi upload).

## 1. Tóm tắt

- Trong 27 ngày, honeypot nhận **8.739 phiên SSH từ 1.234 IP**. 29 phiên đăng nhập được và có 239 lệnh shell.
- **Không có gì thoát ra ngoài.** Seccomp, AppArmor và egress không chặn một hành động nào của attacker, vì Cowrie không bao giờ thực thi file của attacker. Ba lớp đó là lớp dự phòng, và lần này chưa cần tới.
- Phần lớn traffic là brute force tự động. Chiến dịch đáng kể nhất là **worm SSH viết bằng Go, kèm XMRig**:
  - upload 9 lần;
  - 2 lần nhận đủ file 30,3 MB và gửi lệnh chạy, kèm danh sách khoảng 50 IP khác.
- Ngày 16/12 mình mở thêm 13 mật khẩu yếu. Hiệu quả rất rõ:
  - số lần đăng nhập thành công tăng từ **0,5/ngày lên khoảng 3/ngày**;
  - số lệnh tăng từ 18 lên 221.
- Giá phải trả là bot hiện đại **nhận ra shell giả**. Có 4 kỹ thuật làm lộ Cowrie, xem mục 4. Đây là giới hạn của honeypot tương tác trung bình. Bước tiếp theo đáng làm là thí nghiệm C: chuyển lệnh sang một backend thật đặt trong sandbox.

## 2. Thiết lập

| Thành phần | Cấu hình |
|---|---|
| Host | AWS EC2 t3.small, ap-southeast-2. SSH quản trị ở cổng 1022, chỉ dùng key. Hardening T1.x tạo lại bằng `bootstrap-host.sh` |
| Honeypot | Cowrie trong Docker. User không phải root, `cap_drop: ALL`, rootfs read-only, giới hạn tài nguyên |
| Persona | Banner, hostname và filesystem giả giống một Ubuntu thật. Userdb chỉ nhận mật khẩu yếu, từ chối `root/root`, `root/123456` và mọi mật khẩu ngẫu nhiên |
| Seccomp (T2.3) | Allowlist 101 syscall, `ERRNO` cho phần còn lại |
| AppArmor (T2.4) | Profile `cowrie`: chỉ được exec `python3`, chỉ ghi vào `var/` và `/tmp` |
| Egress (T2.5) | Chặn mạng nội bộ, IMDS, host và SMTP. DNS chỉ tới 1.1.1.1 và 9.9.9.9. Tối đa 30 kết nối TCP mới mỗi phút |
| Dashboard (T5.1) | "SSH Trap", public qua Cloudflare quick tunnel. Container riêng, không có egress, đọc log read-only |

Các mốc thay đổi:

| Ngày | Thay đổi |
|---|---|
| 25/11 | Đưa lên AWS |
| 26/11 | Áp seccomp, AppArmor và egress, rồi reboot để kiểm tra persistence |
| 27/11 | Bật dashboard |
| 15/12 | Thêm `root/ubuntu` |
| 16/12 | Thêm 12 mật khẩu yếu nữa |

## 3. Số liệu tổng

| | Trước 16/12 (21 ngày) | Sau 16/12 (6,1 ngày) | Tổng |
|---|---|---|---|
| Phiên SSH | 6.689 | 2.050 | **8.739** |
| IP khác nhau | 976 | 277 | **1.234** |
| Đăng nhập sai | 4.556 | 1.578 | 6.134 |
| Đăng nhập thành công | 11 (0,5/ngày) | 18 (≈3/ngày) | **29** |
| Lệnh shell | 18 | 221 | 239 |
| Upload file (SFTP/SCP) | 8 | 3 | 11 |
| Port-forward (proxy) | 0 | 1 (kiểm tra `google.com:443`) | 1 |

Credential bot đăng nhập thành công:

| Credential | Số lần |
|---|---|
| `ubuntu/ubuntu` | 12 |
| `root/admin` | 4 |
| `root/1qaz2wsx` | 2 |
| `root/1234`, `root/12345678`, `root/toor`, `root/password`, `root/ubuntu`, `root/admin123`, `root/qwerty123`, `root/P@ssw0rd`, `admin/admin`, `test/test`, `user/user` | 1 mỗi cặp |

Client:
- `SSH-2.0-Go` chiếm 6.231 trên 8.739 phiên, tức 71%. Công cụ tấn công SSH gần như đều viết bằng Go.
- Phần còn lại là ZGrab, `libssh`, OpenSSH (keyscan) và client HTTP gõ nhầm cổng.

**Đợt brute force lớn nhất:** ngày 15–16/12, một IP thuộc dải Cloudflare (`104.28.x.x`, nhiều khả năng là WARP) thử 2.663 mật khẩu `root` từ wordlist, mỗi mật khẩu một lần. Dùng VPN miễn phí làm lớp ẩn danh cho brute force là chuyện phổ biến.

### Ảnh dashboard lúc khép dự án (22/12)

Ảnh chụp dashboard public "SSH Trap" ở chế độ 30 ngày. Trong ảnh, IP **không được che**, đúng như dashboard public đã hiển thị, khác với phần chữ của báo cáo.

**Tổng quan:** các ô KPI, bản đồ tấn công, live tail.

![Tổng quan: KPI, bản đồ tấn công, live tail](../images/dashboard-1-overview-map-livetail.png)

**Hoạt động theo ngày, heatmap theo giờ, credential bị thử.** Hai đỉnh ngày 15–16/12 là đợt brute force từ dải Cloudflare. Đường "shell activity" nhô lên sau ngày 16/12, khi mở thêm mật khẩu.

![Hoạt động, heatmap, credential](../images/dashboard-2-activity-credentials.png)

**Log phiên của bot, top lệnh, credential vào được, payload.** Thấy rõ bot xác minh credential 77.239.124.x (mục 4.2), script trinh sát (mục 4.6) và các lần upload `sshd` hoặc `hw`.

![Log phiên, lệnh, payload](../images/dashboard-3-sessions-commands-payloads.png)

**Ai đang tấn công:** quốc gia, ASN, top IP, SSH client và HASSH, các kỷ lục.
- "Liberia" đứng đầu chỉ là do GeoIP gán dải IP Cloudflare của đợt brute force cho quốc gia đó, không có nghĩa là tấn công thật sự đến từ Liberia.
- Banner `MGLNDD_16.179.164.92_22` làm lộ IP của VM (xem bài học số 4).

![Quốc gia, ASN, IP, client, kỷ lục](../images/dashboard-4-attackers-asn-records.png)

## 4. Các nhóm hành vi sau đăng nhập

### 4.1 Worm SSH "sshd" (Go + XMRig): chiến dịch chính

- HASSH `98ddc5604ef6a1006a2b49a58759fbe6`, 1.438 phiên. Credential `ubuntu:ubuntu`, sau 16/12 có thêm `root:ubuntu`.
- Upload `sshd` qua SFTP vào `./.<19 chữ số>/`. Phân tích tĩnh nằm ở [báo cáo 29/11](2026-11-29-deep-attackers.md#phân-tích-tĩnh-payload).

| Ngày | Kích thước nhận được | Kết quả |
|---|---|---|
| 26/11, 29/11, 01/12 | 14,8 / 14,5 / 16,6 MB | timeout khoảng 300 giây |
| **05/12, 06/12** | **30.304.472 byte (đủ file)** | gửi lệnh chạy |
| 06/12 (lần 2), 09/12, 11/12, 18/12 | 3,0 / 0,4 / 6,0 / 0,9 MB | timeout hoặc ngắt kết nối |

Mỗi lần upload đến từ một IP khác, phần lớn ở Trung Quốc. Đó chính là các máy đã bị nhiễm đang đi quét tiếp.

**Lệnh sau khi upload đủ** (05/12):

```sh
chmod +x ./.432441167209972604/sshd;nohup ./.432441167209972604/sshd 115.191.x.x 0.0.0.0 101.91.x.x ... (≈50 IP) &
```

- Danh sách IP truyền vào khác nhau ở mỗi lần, nhưng trùng nhau khá nhiều. Phần lớn là máy cloud và máy ở Trung Quốc.
- Đây có thể là danh sách các máy nhiễm khác (peer hoặc relay), hoặc danh sách mục tiêu. Chưa phân tích động nên chưa khẳng định được.
- Bản đủ vẫn chứa cùng Discord webhook `960954050583613549`, nên là cùng họ worm.

### 4.2 Bot "xác minh credential" (77.239.124.x)

- Đăng nhập thành công **8 lần với 8 mật khẩu khác nhau** trong 3 giờ ngày 21/12.
- Mỗi lần chỉ chạy `uname -s -v -n -r -m` rồi thoát.
- Đây là bot kiểm tra xem credential còn dùng được không, nhiều khả năng để bán danh sách hoặc giao cho bot khác.
- Bot này cũng **là ví dụ của rủi ro bị fingerprint** mà mình đã lường trước khi mở nhiều mật khẩu. Một máy thật không nhận 8 mật khẩu root khác nhau.

### 4.3 Bot dò khả năng của shell (92.118.39.x, 17/12)

- Đăng nhập bằng `root/1234`, rồi trong 20 giây gửi 49 lệnh kiểm tra:
  - phép tính `$((941*423+82))`, `$$`;
  - positional args;
  - **định nghĩa hàm shell** `_filter_find_utility() {...}`.
- Script chạy lần lượt qua `sh`, `/bin/sh`, `/usr/bin/sh`, `bash`, `/bin/bash` và `/bin/dash`.
- Cowrie không hỗ trợ định nghĩa hàm, nên mọi lần đều trả `command.failed`.
- Bot thoát và **không quay lại**. Ngày 19/12 có kết nối lại nhưng không đăng nhập.
- Đây là kiểu fingerprint rẻ và hiệu quả nhất với honeypot giả lập.

### 4.4 Dropper gửi binary qua stdin (39.172.x.x, client `russh_0.51.1`, 18/12)

```sh
echo 1 > /dev/null && cat /bin/echo      # đọc binary có sẵn để biết kiến trúc CPU
echo 12345678 > /tmp/.opass              # lưu lại mật khẩu vừa dùng để đăng nhập
head -c 3716336 > /tmp/sFflhqqzEt        # nhận 3,7 MB binary qua stdin
```

- Bot không cần `wget`, `curl` hay SFTP. Binary được đẩy thẳng qua kênh lệnh.
- Cowrie không giả lập `head -c N` đọc stdin, nên phần binary bị hiểu thành hàng trăm "lệnh" rác. Kết quả là **chỉ bắt được file `.opass` 9 byte, không bắt được payload**.
- Mình có thể lưu nhật ký TTY để dựng lại payload từ luồng byte, nhưng chưa làm.

### 4.5 Thăm dò kiến trúc bằng ELF tí hon (192.42.116.x, 20/12)

- Upload qua SCP hai file `hw` vào `/bin/e3f3bbvw6bbc2jrgxogxt3sym6`:
  - ELF x86-64, 512 byte;
  - ELF i386, 348 byte.
- Sau đó chạy file và xóa file.
- Trên Cowrie lệnh chạy luôn thất bại, nên bot thử lần lượt từng kiến trúc rồi bỏ đi.
- Đây là bước **chọn đúng bản payload theo CPU**. Một honeypot không chạy được binary nào cũng là dấu hiệu bất thường.

### 4.6 Script trinh sát chung (121.193.x.x và 125.16.x.x, 20–21/12)

```sh
/ip cloud print                                      # thử lệnh router MikroTik
ps | grep '[Mm]iner'                                 # đã có miner khác chưa
ls -la ~/.local/share/TelegramDesktop/tdata ...      # phiên Telegram Desktop để đánh cắp
ls /dev/ttyGSM* /dev/ttyUSB-mod* /var/spool/sms/*    # modem GSM/SMS để gửi tin rác hoặc lấy OTP
locate D877F783D5D3EF8Cs                             # thư mục dữ liệu Telegram
```

Hai IP ở hai quốc gia chạy cùng một script. Script dò cùng lúc router, desktop và gateway SMS, tức là kiểu bot đa năng tìm mọi thứ có thể bán.

### 4.7 Người thật (27.72.x.x, Viettel, 01/12)

- Client `OpenSSH_for_Windows_9.8`.
- Đoán sai vài lần rồi vào bằng `ubuntu/ubuntu`.
- Gõ nhầm (`shuwodnw`), rồi `shutdown now`, `reboot`, `apt update`, `sudo su`.
- **Chưa xác nhận** đây là người quen thử hay một attacker thật.

## 5. Các lớp phòng thủ: kết quả thực tế

| Lớp | Số lần chặn do attacker | Ghi chú |
|---|---|---|
| Seccomp | **0** | 3 sự kiện ngày 26/11 lúc 10:49 là do mình kiểm tra sau reboot (`clone3` bị ENOSYS là thiết kế, `socket` AF_NETLINK do `prove.sh`) |
| AppArmor | **0** | |
| Egress `COWRIE-DROP` | **0** | Cowrie không tự mở kết nối ra ngoài thay attacker, trừ yêu cầu port-forward duy nhất (tới google.com:443, được phép) |
| Kiểm tra 24h (`check-hardening.sh`) | sạch | không lỗi; container chỉ restart do mình chủ động |

**Kết luận:** với Cowrie, an toàn chủ yếu đến từ thiết kế, vì Cowrie không thực thi gì. Seccomp, AppArmor và egress là bảo hiểm cho trường hợp Cowrie có lỗ hổng RCE, và chúng đã được kiểm chứng bằng test ở T2.3–T2.5 chứ không phải bằng tấn công thật. Nếu làm thí nghiệm C (có shell thật), ba lớp này sẽ trở thành tuyến phòng thủ chính.

## 6. Bài học

1. **Honeypot tương tác trung bình bị nhận ra khá nhanh.** Có 4 cách độc lập làm lộ Cowrie trong dữ liệu:
   - hàm shell không chạy;
   - binary đẩy qua stdin không ghi được;
   - không chạy được ELF;
   - một máy nhận nhiều mật khẩu root.

   Bot nào làm nhiều hơn brute force rồi upload đều có cơ chế kiểm tra kiểu này.
2. **Mật khẩu yếu nên lấy từ chính log của mình.** Mở 13 mật khẩu theo thứ hạng "số IP khác nhau đã thử" làm số đăng nhập thành công tăng khoảng 6 lần.
3. **Đừng kết luận "bot phát hiện honeypot" khi chưa đo.** Ví dụ bot dừng sau khi upload ở báo cáo 29/11 là do mạng chậm và timeout 300 giây. Bằng chứng: 2 lần upload sau đó đủ file và bot chạy lệnh tiếp.
4. **Dashboard public làm lộ IP thật của VM** qua banner scanner `MGLNDD_<IP>_22`, dù đã dùng tunnel. Lần sau nên lọc IP của chính VM khỏi mọi chuỗi hiển thị.
5. **Ghi log đầy đủ trước khi suy luận.** Lỗi userdb ASCII hồi T2.1 và lỗi printk ratelimit ở T2.3 đều chỉ tìm ra nhờ đọc log.

## 7. IOC

| Loại | Giá trị |
|---|---|
| HASSH worm | `98ddc5604ef6a1006a2b49a58759fbe6` |
| Worm, bản đủ (ELF x86-64, Go) | `94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00` (30.304.472 byte) |
| Worm, các bản thiếu | `3e9b22ca…`, `5d6e2d1f…`, `fad93f80…`, `15d2ae90…`, `12de77be…`, `12e975c6…`, `6869ce81…` (hash của file không trọn, không dùng để tra cứu) |
| Discord webhook ID | `960954050583613549` |
| Probe kiến trúc `hw` | `e374a7ad447d2cf791ecae122894a51ba723901ea132e7fa16cd47c44e4a1769` (x86-64), `f74a8b06db4f8f48f4a19ea5c01bade2a0dfb9290c4ed04a3f1a3eaa298a843d` (i386) |
| Đường dẫn | `./.<19 chữ số>/sshd`, `/bin/e3f3bbvw6bbc2jrgxogxt3sym6`, `/tmp/.opass` |

Danh sách đầy đủ có hash, kích thước và thời điểm nằm ở `raw/2026-12-22-final/downloads-manifest.txt`. Các file 2–3 KB ngày 26/11 từ 10:25 đến 10:49 là file test SFTP/SCP của mình, không phải của attacker.

## 8. Dữ liệu lưu lại

Thư mục `reports/raw/2026-12-22-final/`. Đã nằm trong `.gitignore`, vì chứa IP thật.

| File | Nội dung |
|---|---|
| `cowrie-logs.tar.gz` | toàn bộ log JSON và nhật ký TTY của Cowrie (1,1 MB nén) |
| `downloads-manifest.txt` | hash, kích thước, thời điểm của 22 file bắt được. **Không** lưu malware về máy local |
| `final-stats.txt` | output script thống kê cuối |
| `SHA256SUMS` | |

Malware chỉ tồn tại trên VM và sẽ mất khi xóa VM. Muốn giữ cho phân tích sau này thì phải nộp hash hoặc mẫu lên MalwareBazaar **trước** khi xóa.

## 9. Checklist khép dự án

Trên AWS:
- [ ] (Tùy chọn) Nộp mẫu `94f2e4d8…` lên MalwareBazaar, hoặc ít nhất tra hash trên VirusTotal
- [ ] Terminate EC2 instance và kiểm tra EBS volume đã bị xóa theo (`DeleteOnTermination`)
- [ ] Xóa snapshot hoặc AMI nếu có
- [ ] Release Elastic IP nếu đã cấp; IP không gắn vào máy nào vẫn bị tính tiền
- [ ] Xóa Security Group và key pair của honeypot
- [ ] Xóa IAM user hoặc access key dùng riêng cho bài test (nếu có)
- [ ] Kiểm tra Billing trong vài ngày sau

Bên ngoài AWS:
- [ ] Quick tunnel Cloudflare tự mất khi VM tắt. Nếu đã tạo named tunnel thì xóa trong Cloudflare Zero Trust
- [ ] Kiểm tra lại resource group Azure cũ (VM lỗi ngày 25/11) đã bị xóa
- [ ] (Tùy chọn) Báo cáo Discord webhook lạm dụng cho Discord Trust & Safety

Trên máy local:
- [ ] Xóa file `ssh` ở gốc repo (chứa mật khẩu)
- [ ] Gỡ alias `honeypot` trong `~/.ssh/config` và các dòng tương ứng trong `~/.ssh/known_hosts`
- [ ] Gỡ hoặc giữ lại key SSH dùng riêng cho VM
