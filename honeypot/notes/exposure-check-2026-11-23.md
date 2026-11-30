# Kiểm tra tấn công trước khi hardening (2026-11-23)

Nguồn: `/var/log/auth.log*`, `/var/log/ufw.log`, `journalctl` (azureuser đọc được nhờ group `adm`), `last`. Mentor chạy chỉ đọc, không sudo.

> IP của chính bạn được che thành `IP-nhà-A/B/C/D`. IP kẻ tấn công che octet cuối theo README mục 10.

## Kết luận nhanh

| Câu hỏi | Trả lời |
|---|---|
| Có ai tấn công không? | **Có, rất nhiều.** sshd **thật** ở cổng 22 bị dò mật khẩu liên tục từ 17/11 tới 21/11 |
| Có ai vào được không? | **Không thấy dấu hiệu.** Mọi lần đăng nhập thành công đều là `azureuser` từ 4 IP Việt Nam, nhiều khả năng là của bạn (**cần bạn xác nhận**). Không có user lạ, `authorized_keys` chỉ có 1 key `honeypot-vps` |
| NSG có thật sự chỉ mở cho IP của bạn? | **Không.** UFW đã chặn gói tin từ **502 IP khác nhau** kể từ 22/11. Nếu NSG chỉ cho IP của bạn thì những gói này không thể tới VM. **NSG đang mở cho Internet**, ít nhất với các cổng 22, 23, 80, 443, 1022 |
| Cowrie đã bị tấn công chưa? | **Gần như chắc chắn có.** Từ khoảng 11:42 ngày 22/11, UFW không còn ghi chặn cổng 22, vì Docker DNAT vào Cowrie và bỏ qua UFW (đúng bài học T2.1). Cowrie đã **lộ ra Internet khoảng 17 giờ** với cấu hình "trần". Cần `sudo` để đọc log Cowrie (xem bên dưới) |

## Số liệu: sshd thật ở cổng 22 (17/11 17:08 → 21/11 11:45)

| Chỉ số | Giá trị |
|---|---|
| **Lần tấn công đầu tiên** | `17/11 17:08:29`, chỉ **khoảng 3 giây** sau khi sshd khởi động (`17:08:26`). Thực ra `ssh.service` được `ssh.socket` đánh thức *chính bởi kết nối của kẻ tấn công*. VM boot lúc `17:04:47`, tức là chưa tới **4 phút** sau khi có IP public |
| `Failed password` | **24.825** |
| `Invalid user` | **14.802** |
| `Failed password for root` | **10.217** (root đã khóa sẵn, nên vô hại) |
| Số IP tấn công khác nhau | **95** |
| Số username khác nhau được thử | **960** |
| Kết thúc | `21/11 11:45:20`, đúng lúc sshd chuyển sang cổng 1022 (T1.3) |

**Theo ngày:**

| Ngày | Số sự kiện thất bại |
|---|---|
| 17/11 (từ 17:08) | 2.745 |
| 18/11 | 3.515 |
| 19/11 | 12.427 |
| 20/11 | 13.598 |
| 21/11 (tới 11:45) | 7.342 |

**Top username:** `admin` (785), `ubuntu` (767), `y2unix` (512), `user` (451), `deploy` (366), `test` (288), `user1` (200), **`claude` (161)**, `postgres` (143).

**Top IP tấn công:** `77.239.124.x` (2 IP, khoảng 5.200 lần), một dải **`109.160.32.x`** gồm ít nhất 12 IP, mỗi IP **đúng khoảng 2.094 lần**. Đây là botnet chạy cùng một kịch bản. Tiếp theo là `191.96.225.x` (1.369).

## Đăng nhập thành công: cần bạn xác nhận

| IP | Phương thức | Số lần | Thời gian |
|---|---|---|---|
| IP-nhà-A (`27.72.x.x`) | **password** ×2, publickey ×2 | 4 | 18/11 sáng |
| IP-nhà-B (`42.112.x.x`) | **password** ×2, publickey ×2 | 4 | 18/11 chiều |
| IP-nhà-C (`118.68.x.x`) | publickey | 7 | 21/11 |
| IP-nhà-D (`1.52.x.x`) | publickey | 24 | 21–23/11 |

- 4 lần **đăng nhập bằng mật khẩu** đều vào ngày 18/11, trước khi tắt mật khẩu (T1.2). Đúng lúc đó bot đang dò, nên đây là khoảng thời gian rủi ro thật.
- 👉 **Bạn kiểm tra:** 4 IP này có phải của bạn không (nhà, 4G, công ty)? Nếu có IP nào lạ thì đó là **sự cố**: xử lý VM như đã bị chiếm, dựng lại từ đầu.
- Dấu hiệu tốt:
  - không có user mới có shell (chỉ `root`, `sync`, `azureuser`);
  - `authorized_keys` chỉ có 1 key, sửa lần cuối 18/11 16:27, khớp với lúc bạn thêm key;
  - `last` không có phiên lạ.

## UFW chặn gì (22/11 00:00 → 23/11 04:34)

- **502 IP nguồn khác nhau.**
- Theo cổng: **23** (Telnet, 403), **443** (284), **80** (143), **22** (37, tất cả trước 11:42 ngày 22/11), **1024** (19), **40000** (12)...
- Cổng 23 bị dò nhiều nhất, khớp với dự đoán ở T1.3 về botnet Mirai.

## VM có bị ảnh hưởng không? Triage (mentor, chỉ đọc)

| Kiểm tra | Kết quả | Kết luận |
|---|---|---|
| Tải hệ thống (`uptime`) | load 0.14 / 0.12 / 0.09 | Bình thường |
| Process dùng CPU cao | Không có gì lạ: Cowrie (UID 999) 0.8%, containerd, chronyd, waagent | Không có miner |
| **CPU theo ngày (sysstat)** | %idle thấp nhất mỗi ngày: 17/11 97.5 · 18/11 86.8 · 19/11 93.5 · 20/11 98.6 · 21/11 98.9 · 22/11 95.2 · 23/11 97.7 | **Không có dấu hiệu đào coin** trong cả 7 ngày. Mức thấp nhất (18/11) rơi đúng ngày bạn cài đặt, cập nhật |
| **Mạng ra theo ngày (eth0 tx)** | Tối đa khoảng 1.6–12 kB/s | **Không có dấu hiệu VM bị dùng làm proxy, gửi spam hay DDoS.** Nếu bị dùng như vậy, con số sẽ là hàng trăm kB/s đến MB/s |
| Kết nối đang mở | Chỉ 1: phiên SSH quản trị từ **IP-nhà-A** | Cũng xác nhận IP-nhà-A là của bạn |
| `/tmp`, `/var/tmp`, `/dev/shm` | Chỉ có thư mục hệ thống (`systemd-private-*`, `.X11-unix`...) | Không có file lạ |
| File hệ thống sửa sau 17/11 | `/etc/shadow` (21/11, đổi mật khẩu ở T1.2), `/etc/hostname` (18/11), `/etc/group`+`gshadow` (22/11 11:35, cài Docker tạo group `docker`), netplan (22/11 10:00, cloud-init lúc reboot) | Tất cả khớp với việc bạn đã làm |
| Unit systemd tự thêm | Chỉ 3 symlink mặc định từ 25/10 (lúc build image) | Không có persistence lạ |
| User, `authorized_keys`, `last` | (xem mục trên) | Sạch |

**Kết luận:** **không thấy dấu hiệu host bị xâm nhập.** Điều cứu bạn là:
- root bị khóa sẵn;
- mật khẩu azureuser (dù yếu) không bị đoán trúng trong khoảng 1,5 ngày trước khi tắt đăng nhập bằng mật khẩu (18/11 → 21/11 bạn đã tắt);
- sau đó chỉ còn key.

**Giới hạn của triage này:**
- **Không có quyền root**: chưa xem được crontab của root, `/root`, log Cowrie, bên trong container.
- **Nếu kẻ tấn công đã có root**, họ có thể xóa dấu vết; triage từ bên trong một máy đã bị chiếm không bao giờ chắc chắn 100%.
- Với mức bằng chứng hiện tại (không có đăng nhập lạ), rủi ro đó thấp.
- **Phần Cowrie:** Cowrie chỉ *giả lập* shell, nên lệnh của kẻ tấn công **không chạy trên host**. Nhưng cần kiểm tra log Cowrie xem có ai dùng **SSH port forwarding (`direct-tcpip`)** qua Cowrie không, vì khi đó VM có thể bị dùng làm proxy. Số liệu tx thấp cho thấy khả năng này thấp.

## Log đã lưu

Mentor đã tải về `honeypot/reports/raw/2026-11-23/` (29 MB, **đã gitignore**, có `SHA256SUMS`):

| File | Nội dung |
|---|---|
| `auth.log`, `auth.log.1` | Toàn bộ log xác thực từ 17/11 |
| `ufw.log`, `ufw.log.1` | Gói tin UFW chặn |
| `journal-ssh.log` | journal của `ssh` + `ssh.socket` |
| `journal-docker.log` | journal của Docker |
| `last.txt` | Lịch sử đăng nhập, reboot |
| `sa22`, `sa23`, `sar17`–`sar22` | Lịch sử CPU, mạng (sysstat) |

**Log Cowrie:** ✅ đã lưu (`cowrie-2026-11-23.log`, 41.283 dòng, sha256 `fe5606bf…de26e`) và **đã phân tích** trong [../reports/2026-11-23-early-exposure.md](../reports/2026-11-23-early-exposure.md):
- 1.542 kết nối, 79 IP;
- **1 mẫu malware** (SHA-256 `94f2e4d8…4c00`);
- bot dò honeypot;
- 3 yêu cầu proxy bị Cowrie bỏ.

`docker diff` trống vì dữ liệu Cowrie nằm trong **volume** chứ không ở lớp ghi được của container.

*(Lệnh bạn đã chạy để lưu log:)*

```bash
sudo docker logs cowrie > ~/cowrie-2026-11-23.log 2>&1
sudo docker diff cowrie | grep -iE 'log|download|tty' | head -20     # tìm thư mục log JSON và file đã tải
sudo chown azureuser:azureuser ~/cowrie-2026-11-23.log
```

Rồi nhắn mentor để tải về và phân tích.

## ⚠️ Việc cần làm ngay

1. **Kiểm tra NSG trên Azure portal.** Rule inbound nào đang cho `Any`/`Internet`? Quyết định:
   - **A. Thu hẹp lại như kế hoạch** (chỉ IP của bạn), hoàn thành T2.2–T2.5 rồi mới mở. Khuyến nghị.
   - **B. Chấp nhận** honeypot đã "mở sớm" và coi đây là dữ liệu thật. Nhưng Cowrie đang chạy cấu hình *trần*, container ra Internet tự do và gọi được IMDS.
2. **Đọc log Cowrie** (cần sudo):
   ```bash
   sudo docker logs cowrie 2>&1 | grep -c 'New connection'
   sudo docker logs cowrie 2>&1 | grep 'New connection' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort -u | wc -l
   sudo docker logs cowrie 2>&1 | grep -iE 'login attempt' | head -20
   sudo docker logs cowrie 2>&1 | grep -iE 'CMD:' | head -30
   sudo docker logs cowrie 2>&1 | grep -iE 'download|wget|curl' | head -20
   ```
3. **Giữ lại bằng chứng** trước khi thay đổi gì (dữ liệu quý cho báo cáo):
   ```bash
   sudo docker logs cowrie > ~/cowrie-baseline-$(date +%F).log 2>&1
   sudo cp /var/log/auth.log* /var/log/ufw.log* ~/   # rồi scp về máy bạn
   ```
4. Kiểm tra VM **có managed identity không** (portal → VM → Identity). Nếu có, IMDS sẽ trả token Azure cho bất kỳ ai gọi được nó từ trong VM.

## Lệnh mentor đã chạy

```bash
ls -l /var/log/auth.log* /var/log/ufw.log*
journalctl -u ssh -u ssh.socket --no-pager -o short-iso | head -2
zgrep -h "Accepted" /var/log/auth.log*                                   # đăng nhập thành công
zgrep -hE "Failed password|Invalid user" /var/log/auth.log* | grep -oE "from [0-9a-f.:]+" | sort | uniq -c | sort -rn | head -15
zgrep -hE "Failed password|Invalid user" /var/log/auth.log* | cut -c1-10 | sort | uniq -c        # theo ngày
zgrep -hE "Invalid user" /var/log/auth.log* | awk '{for(i=1;i<=NF;i++) if($i=="user") print $(i+1)}' | sort | uniq -c | sort -rn | head
zgrep -hE "Failed password|Invalid user" /var/log/auth.log* | sort | sed -n '1p;$p'             # lần đầu, lần cuối
awk -F: '$7 !~ /(nologin|false)$/ {print $1, $3, $7}' /etc/passwd
awk '{print $1, $NF}' ~/.ssh/authorized_keys; ls -la ~/.ssh/
last -i -F
grep "UFW BLOCK" /var/log/ufw.log | grep -oE "SRC=[0-9.]+" | sort -u | wc -l                    # 502
grep "UFW BLOCK" /var/log/ufw.log | grep -oE "DPT=[0-9]+" | sort | uniq -c | sort -rn | head
grep "UFW BLOCK" /var/log/ufw.log | grep "DPT=22 " | cut -c1-19 | sed -n '1p;$p'
journalctl -u docker --no-pager -o short-iso | grep -iE "started|container" | tail -3
```
