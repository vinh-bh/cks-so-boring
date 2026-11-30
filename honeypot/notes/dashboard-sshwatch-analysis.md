# Phân tích dashboard SSHWATCH (AnonyViet), 2026-11-26

Nguồn: trang HTML người dùng lưu từ trình duyệt (`~/Downloads/SSHWATCH · AnonyViet.html` + thư mục `_files`). Chỉ đọc được **frontend**. Backend là suy ra từ API mà JS gọi.

## 1. Frontend

| Thành phần | Chi tiết |
|---|---|
| Trang | 1 file HTML, CSS inline, JS vanilla trong 1 IIFE (~28 KB), không framework |
| Biểu đồ | **ECharts** (`echarts.min.js`) + `world.js` (bản đồ thế giới GeoJSON đăng ký `echarts.registerMap('world')`) |
| Bản đồ | ECharts `geo` + series `map` (tô màu quốc gia theo √count), `scatter` (điểm nguồn tấn công `[lon,lat,count]`), `effectScatter` (server nhấp nháy) |
| Tia tấn công | **Canvas riêng** (`#fx`) đè lên bản đồ, vẽ đường cong Bézier bậc 2 bằng `requestAnimationFrame`; đầu tia sáng, cuối tia vòng tròn lan. Toạ độ lấy từ `map.convertToPixel()` |
| Live tail | `<div>` tối đa 80 dòng, chèn đầu danh sách, mỗi dòng: giờ, mã nước, IP, user:pass / lệnh, nhãn (DENIED, PROBE, FAKE SHELL, CMD, WP BRUTE, SCAN, BANNED) |
| Bot session log | Gom lệnh cùng IP cách nhau < 5 phút thành 1 "session", hiện prompt giả `root@srv-prod-01:~#` |
| Cảnh báo | Banner "BURST" khi một IP có 8 lần thử trong 20 s (đếm ở client), banner khi bot vào fake shell hoặc bị fail2ban ban |
| Biểu đồ khác | Line chart xếp chồng theo dịch vụ, heatmap giờ × thứ (7 ngày), histogram độ dài mật khẩu, sparkline 30 phút |
| Chống XSS | Mọi chuỗi từ attacker đi qua `esc()` (escape `& < > " '`) và `clip()` trước khi gán `innerHTML` |
| Hạ tầng | Sau **Cloudflare** (beacon `data-cf-beacon`); trang trả 403 cho client tự động là do Cloudflare chặn bot |

## 2. Cách lấy dữ liệu (2 kênh)

```
Trình duyệt                                  Server
  │  EventSource('/events')  ── SSE ───────▶  đẩy liên tục:
  │      {kind:"event", event:{...}}            mỗi dòng log đã chuẩn hoá
  │      {kind:"stats", stats:{...}}            snapshot thống kê (view mặc định all/24h)
  │
  │  fetch('/api/stats?svc=ssh&range=7d')       khi người xem đổi tab: poll 15 s
  │  (không có EventSource → poll 10 s)
  │
  └─ /explore#ip=<ip>                         trang tra cứu toàn bộ lịch sử 1 IP
```

- **SSE**, không phải WebSocket: chỉ cần server → client, tự reconnect, đi qua Cloudflare dễ.
- Client giữ `seen` (Set id) để không hiện trùng event giữa snapshot và stream.

### Schema event (suy từ `lineHtml`/`onEvent`)
```json
{"id":"…","ts":1764147000,"svc":"ssh|web|mail|ftp|scan",
 "type":"failed|probe|login|cmd|ban|scan|attack",
 "ip":"x.x.x.x","cc":"GB","country":"…","city":"…","asn":"AS14061 DigitalOcean",
 "lat":51.5,"lon":-0.1,"user":"root","pass":"123456","detail":"…",
 "client":"SSH-2.0-libssh_0.7.4","hassh":"…","jail":"sshd"}
```

### Schema `/api/stats` (các trường chính)
- KPI: `hostile, attempts, probes, last_60s, rate_5m, unique_ips, new_ips, returning_ips, unique_countries, unique_asns, logins, cmd_total, bans`
- Chuỗi thời gian: `series{start,bucket,n,data{ssh:[…],web:[…]}}`, `series_minute`, `heat[7][24]`, `tz_offset_min`
- Top: `top_users, top_passwords, top_combos, commands, malware_urls, toolkits, hassh, web_paths, web_tools, ports, countries, top_ips`
- Mật khẩu: `pw_lengths[21], pw_distinct, pw_common_pct` (so với wordlist top-10k)
- Bản đồ: `sources[[lon,lat,count]]`, `target{lat,lon,cc,city}`
- fail2ban: `banned_now[{ip,cc,jail,since,until}]`, `f2b_running`, `blocklist_count`
- Kỷ lục: `records{record_day, persistent_ip, busiest_hour_ip, all_ips, all_passwords}`, `total_all, first_ts`
- `recent` (danh sách event đổ sẵn vào live tail), `recent_commands`

## 3. Backend (suy luận)

Sensor ghi trên trang: `ssh-honeypot` (:22, :2222, fake shell "executes nothing"), `web-logs`, `mail`, `ftp`, `port-scan` (file `sshwatch-scan.log`), `fail2ban`.

```
cowrie.json ─┐
nginx access ─┤                ┌─ GeoIP City + ASN (MaxMind GeoLite2)
mail/ftp log ─┼─▶ tailer ──▶ chuẩn hoá ─┼─ lưu DB (gần như chắc SQLite: có archive, /explore, 30d, record all-time)
iptables LOG ─┤   (async)      └─ pub/sub trong RAM ──▶ SSE /events
fail2ban ─────┘                              │
                                 query aggregate theo svc/range ──▶ /api/stats (cache vài giây)
```

- `hassh`, `client` version, fake shell → dấu hiệu của **Cowrie** (hoặc tự viết tương tự).
- `port-scan`: thường là rule iptables/nft `LOG` cho SYN tới cổng đóng, tailer đọc kernel log.
- `banned_now` có `until`: đọc từ `fail2ban-client` hoặc DB sqlite của fail2ban.
- Một web server nhỏ (Python aiohttp/FastAPI hoặc Go) phục vụ HTML tĩnh + 2 endpoint.

## 4. Quan sát hữu ích cho dự án mình

1. **Bot đang dò honeypot qua shell.** Bot session log có chuỗi lệnh kiểu:
   `printf … "$((507*42+24))"`, `"$$"` (PID), `set -- a b; "$#|$1|$2"` (tham số vị trí), định nghĩa hàm `f_check_…() { …; }`, `echo; echo '…_transport_done'`.
   Mỗi lệnh kiểm một tính năng của shell thật. Shell giả trả sai một cái là lộ. Nên thử bộ lệnh này với Cowrie của mình.
2. Họ hiện **IP đầy đủ và mật khẩu công khai**, và dashboard tự nói đây là honeypot. Mình thì đang chống fingerprint, nên dashboard của mình **không được public** (hoặc chỉ hiện số liệu đã che, đặt ở domain không liên quan).
3. Mô hình 2 kênh (SSE cho live + REST cho view lọc) đơn giản, rất hợp VM 2 GB.
