# Cheat sheet: UFW

## 1. UFW là gì

**UFW (Uncomplicated Firewall)** chỉ là một **lớp giao diện dễ dùng**. Nó không tự lọc gói tin mà sinh ra rule cho tầng bên dưới:

```
ufw allow 1022/tcp              ← bạn gõ lệnh
      │
      ▼
/etc/ufw/user.rules             ← UFW lưu rule (bền qua reboot)
      │
      ▼
iptables (iptables-nft)         ← UFW sinh rule iptables
      │
      ▼
nftables / netfilter (kernel)   ← nơi gói tin thật sự bị lọc
```

Kiểm chứng: `sudo iptables -S | grep 1022` → `-A ufw-user-input -p tcp -m tcp --dport 1022 -j ACCEPT`

## 2. Gói tin đi qua chain nào

| Chain | Gói tin | Default policy của UFW |
|---|---|---|
| **INPUT** | Gửi **cho chính host** (SSH vào 1022) | `incoming` |
| **OUTPUT** | **Host gửi ra** (apt, DNS) | `outgoing` |
| **FORWARD** | **Đi xuyên qua** host, tới nơi khác (traffic container ↔ Internet) | `routed` |

Các lệnh `ufw allow/deny` thông thường chỉ tác động lên **INPUT**. Muốn tác động lên FORWARD thì phải dùng `ufw route ...`.

## 3. File cấu hình

| File | Vai trò |
|---|---|
| `/etc/default/ufw` | Default policy, `IPV6=yes` |
| `/etc/ufw/ufw.conf` | Bật/tắt (`ENABLED=yes`), mức log |
| `/etc/ufw/user.rules`, `user6.rules` | Rule thêm bằng CLI. **Không sửa tay** |
| `/etc/ufw/before.rules`, `after.rules` | Rule chạy trước hoặc sau rule của user: cho phép conntrack `ESTABLISHED`, ICMP, loopback... Chỗ để viết rule nâng cao (NAT, chain riêng) |

## 4. Các khái niệm chính

- **Default policy:** áp dụng khi không rule nào khớp. Cấu hình chuẩn là `deny incoming`, `allow outgoing`, `deny routed`.
- **Thứ tự rule:** **rule khớp đầu tiên thắng**. Xem thứ tự bằng `ufw status numbered`, chèn vào vị trí cụ thể bằng `ufw insert 1 ...`.
- **Các hành động:**

  | Hành động | Phía client thấy | Dùng khi |
  |---|---|---|
  | `allow` | Kết nối được | Dịch vụ hợp lệ |
  | `deny` | **Timed out** (drop âm thầm) | Mặc định, không tiết lộ gì cho kẻ quét |
  | `reject` | **Refused** ngay lập tức | Mạng nội bộ, cần báo lỗi nhanh |
  | `limit` | Bị chặn nếu mở hơn 6 kết nối trong 30 giây | Chống brute force rẻ |

  Lưu ý: `Connection refused` cũng xuất hiện khi cổng được allow nhưng **không có process nào nghe**.
- **Conntrack:** `before.rules` cho phép gói tin thuộc kết nối `ESTABLISHED`. Nhờ vậy `ufw enable` không cắt phiên SSH đang mở, và gói tin trả lời cho các kết nối đi ra được nhận vào.
- **Logging:** `ufw logging low|medium|high`. Log nằm ở `/var/log/ufw.log`, dòng bị chặn có dạng `[UFW BLOCK]`.

## 5. Bảng lệnh

```bash
# Xem
ufw status verbose          # policy + rule
ufw status numbered         # rule có số thứ tự
ufw show added              # rule đã thêm (xem được cả khi chưa enable)
ufw show raw                # rule iptables thật

# Cấu hình
ufw default deny incoming
ufw default allow outgoing
ufw default deny routed
ufw allow 1022/tcp
ufw allow from 1.2.3.4 to any port 1022 proto tcp
ufw allow in on wg0         # theo interface
ufw limit 1022/tcp
ufw route allow ...         # rule cho FORWARD

# Xóa
ufw delete allow 80/tcp
ufw delete 3                # theo số trong status numbered
ufw --force reset           # xóa sạch và disable

# Bật/tắt
ufw --force enable          # không hỏi y/n, dùng trong script
ufw disable
ufw logging medium
```

## 6. Những bẫy cần nhớ (cho dự án honeypot)

1. **Luôn allow cổng SSH trước khi `enable`.** Có Serial Console làm đường dự phòng.
2. **UFW và NSG là hai lớp riêng.** Mở cổng phải mở ở **cả hai** nơi. Khi debug, dùng refused/timeout và log để biết lớp nào đang chặn.
3. **Docker bỏ qua UFW** với cổng publish, vì gói tin đi qua FORWARD chứ không qua INPUT. Rule cho container phải đặt ở `DOCKER-USER` (xem T1.4 câu 5, TODO cho T2.5).
4. **UFW vẫn bảo vệ host khỏi container:** container gọi vào dịch vụ trên host (Loki, Grafana) thì đi qua **INPUT** từ `docker0`, nên UFW chặn được.
5. **Đừng tắt IPv6 trong UFW** (`IPV6=yes`). Nếu để `no`, rule chỉ áp cho IPv4, mà sshd lại nghe cả `[::]`.
6. **Script phải mô tả đúng trạng thái mong muốn.** `ufw allow` chỉ thêm rule, không xóa rule cũ. Vì vậy hãy cân nhắc `reset` rồi áp lại từ đầu.
