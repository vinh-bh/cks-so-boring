# Attacker "vào sâu": phân tích 25/11 → 29/11/2026

**Phạm vi:** toàn bộ log Cowrie trên AWS (thí nghiệm B, từ 25/11 07:01 UTC), loại trừ IP test của mình (172.30.99.1).
**Phương pháp:** tìm phiên có hành vi sau đăng nhập (login thành công, lệnh, tải/upload file, port-forward). Payload chỉ được **phân tích tĩnh** trên VM, trong container `--network none --read-only --cap-drop ALL`. Không chạy file, không tải về máy local.

## Kết quả tổng quát

| | Số |
|---|---|
| Phiên SSH | 841 |
| Phiên có hành vi sau đăng nhập | **2** (cả hai cùng một họ malware) |
| Lệnh shell từ attacker | 0 |
| `wget`/`curl` tải payload | 0 |
| Yêu cầu port-forward (proxy) | 0 |

Phần còn lại là brute force, scanner (ZGrab, `libssh`) và probe không đăng nhập.

## Chiến dịch "sshd" (SSH worm + XMRig)

| | Phiên 1 | Phiên 2 |
|---|---|---|
| Thời điểm (UTC) | 26/11 08:39:58 → 08:44:59 | 29/11 09:21:20 → 09:26:22 |
| IP nguồn | 157.255.x.x (CN, AS136958 China Unicom Guangdong) | 219.144.x.x (CN) |
| Brute force trước đó | 164 lần sai | 172 lần sai |
| Client / HASSH | `SSH-2.0-Go` / `98ddc5604ef6a1006a2b49a58759fbe6` | giống hệt |
| Credential đúng | `ubuntu:ubuntu` | `ubuntu:ubuntu` |
| Hành động | upload qua SFTP file `sshd`, 14.843.904 byte | upload `sshd`, 14.548.992 byte |
| SHA-256 | `3e9b22ca450a78aa2ee279292bc6f73fe6d1a575d8c9035c8fac36740cc28bd3` | `5d6e2d1f138dac8523650b4bfb54905a4b2209c6298bb3384fcd232324801525` |
| Sau upload | không gửi lệnh nào, phiên đóng sau khoảng 300 giây | giống hệt |

Cùng HASSH này còn có **358 phiên từ 4 IP**. Danh sách mật khẩu kiểu "tên dịch vụ" (`root:debian`, `root:nginx`, `root:docker`, `root:vps`…) và `ubuntu:ubuntu` cho thấy cùng một công cụ chạy trên nhiều máy đã bị nhiễm. Đây là hành vi điển hình của **worm**: máy nạn nhân trở thành máy đi quét.

### Phân tích tĩnh payload

Cả hai mẫu gần như giống hệt nhau. Chúng chỉ khác hash, có thể vì mỗi máy nhiễm nhúng cấu hình hoặc ID riêng.

| Đặc điểm | Bằng chứng (chuỗi trong binary) | Ý nghĩa |
|---|---|---|
| ELF 64-bit x86-64, viết bằng Go, đã strip | thư viện `golang.org/x/crypto`, `golang.org/x/net`… | |
| **Lây lan qua SSH** | `golang.org/x/crypto` (SSH client), `github.com/pkg/sftp`, `main.credential` | dò mật khẩu, rồi tự upload bản thân qua SFTP. Khớp với chính hành vi đã quan sát |
| **Đào Monero** | `xmrig_enabled`, `xmrig_algo`, `xmrig_poolAddr`, `xmrig_poolUser`, `xmrig_poolPass`, `xmrig_nicehash`, `main._rig_config` | cấu hình XMRig nhúng sẵn (pool/ví có thể được tải về sau, vì chuỗi pool rõ ràng không có trong binary) |
| **Báo về chủ** | `https://discord.com/api/webhooks/960954050583613549/YAkGomn5…` (token đã cắt) | gửi thông tin máy nhiễm hoặc credential qua Discord webhook |
| Dò IP public của nạn nhân | `api.ipify.org`, `ipinfo.io/ip`, `ident.me`, `checkip.amazonaws.com`, `ip.seeip.org`, `inet-ip.info`, `ipgrab.io` | |
| Thu thập thông tin hệ thống | `github.com/shirou/gopsutil` | CPU, RAM: quyết định số thread để đào |
| **PAM** | `github.com/msteinert/pam` | có thể kiểm tra hoặc thu credential local (cần phân tích động để chắc) |
| Tự cập nhật | `main._update` | |
| Bám trụ | `/lib/systemd/system`, `systemctl enable` | cài service systemd |
| Đội lốt | tên file `sshd` | trộn vào danh sách tiến trình như daemon SSH thật |
| Diệt đối thủ | `kill -9` | |

### Vì sao không gây hại cho honeypot

- Cowrie chỉ **lưu** file upload vào `var/lib/cowrie/downloads/`; không có gì được thực thi.
- Kể cả khi có RCE trong Cowrie, ba lớp vẫn chặn:
  - AppArmor `cowrie` chặn exec file trong volume `var` (đã chứng minh ở T2.4);
  - seccomp chặn `memfd_create`;
  - egress chặn mạng nội bộ, IMDS và host. **Nhưng nó vẫn cho TCP ra Internet (30 kết nối mới/phút)**, nên một miner đã chạy được thì *vẫn kết nối được tới pool*. Lớp bảo vệ thật sự ở đây là việc không có đường nào để thực thi file.
- Bot không gửi lệnh nào sau khi upload: xem mục dưới. **Không phải** vì nó nhận ra honeypot.

## Vì sao bot dừng sau khi upload (phân tích 29/11)

**Kết luận: upload chưa bao giờ xong.** Bot có hạn chót cứng khoảng 5 phút cho cả lần cài, upload quá chậm, nên hết giờ khi mới gửi được khoảng một nửa binary. Nó không tới được bước `chmod` hay chạy file. Nguyên nhân là mạng (khoảng cách CN → Sydney cộng với cách upload của bot), không phải Cowrie, và **không phải dấu hiệu nhận diện honeypot**: một server Linux thật ở Sydney cũng sẽ bị y như vậy.

Bằng chứng:

1. **Log Twisted của Cowrie** (`docker logs cowrie`), phiên 29/11:
   ```
   09:21:22.643  login attempt [ubuntu/ubuntu] succeeded
   09:21:24.040  Asking for subsystem "b'sftp'"
   09:21:25.615  SFTP makeDirectory: b'./.3580993257471442038'
   09:21:26.274  SFTP openFile: b'./.3580993257471442038/sshd'
   09:21:27.823  dispatching: WRITE requestId=3
   …             (444 WRITE, mỗi lần 1 request rồi chờ phản hồi)
   09:26:22.179  dispatching: WRITE (cuối cùng)
   09:26:22.692  SFTP Uploaded file "sshd" …      ← Cowrie đóng file vì MẤT KẾT NỐI
   09:26:22.692  Connection lost after 302473 milliseconds
   ```
   Không có `CLOSE`, `SETSTAT`/`chmod`, `exec` hay kênh thứ hai. Phiên 26/11 cũng vậy (453 WRITE, 301.028 ms). Hai phiên đều đứt ở khoảng **300 giây**, tức là timeout phía bot.
2. **File bị cắt cụt:**
   - kích thước là bội số chẵn của 32 KiB (444 × 32.768 và 453 × 32.768);
   - ELF header khai các segment kéo dài tới byte 30.301.816 và section header tới byte 30.304.472, nên binary thật khoảng **30,3 MB**;
   - hai bản nhận được chỉ có **48,0 % và 49,0 %**;
   - hai "mẫu" có **cùng bố cục ELF**, tức là cùng một file bị cắt ở hai điểm khác nhau.
3. **Tốc độ:** khoảng cách giữa các WRITE có median 0,61 giây, p90 1,0 giây, tức khoảng **53 KB/s**. Bot chỉ gửi 1 request 32 KiB mỗi lần rồi chờ phản hồi, nên thông lượng ≈ 32 KiB / (RTT + thời gian truyền).
4. **Cowrie không phải nút cổ chai.** Đo từ localhost với 3,2 MB:

   | Chế độ | Thời gian | Thông lượng | Mỗi WRITE 32 KiB |
   |---|---|---|---|
   | `sftp -R 1 -B 32768` (giống bot: 1 request mỗi lần) | 0,4 giây | ~7,2 MB/s | **0,004 giây** |
   | `sftp -R 64 -B 32768` | 0,6 giây | ~5,1 MB/s | 0,006 giây |

   Cowrie xử lý mỗi WRITE nhanh hơn khoảng **150 lần** so với tốc độ quan sát được (0,61 giây). Gần như toàn bộ thời gian là đường mạng từ máy nhiễm ở Trung Quốc tới Sydney.
5. **Bot không quay lại:** 0 phiên sau khi upload thất bại, ở cả hai IP. Mỗi máy nhiễm chỉ thử mỗi mục tiêu một lần (worm "bắn rồi đi").

**Muốn thu được mẫu đầy đủ:**
- Không sửa được ở Cowrie, vì giới hạn nằm ở mạng của bot.
- Có thể đặt thêm một sensor gần châu Á (Singapore/Hong Kong/Tokyo). RTT thấp hơn thì 1-request-mỗi-lần nhanh hơn nhiều lần, đủ để xong 30 MB trong 5 phút.
- Hoặc tìm mẫu đầy đủ trên MalwareBazaar/VirusTotal bằng **chuỗi** đặc trưng (Discord webhook ID, `xmrig_poolAddr`, `main._rig_config`) thay vì bằng hash.

## IOC

```
# CHÚ Ý: 2 hash dưới là của file BỊ CẮT (48–49 % của binary ~30,3 MB), sẽ không khớp trên VirusTotal.
sha256  3e9b22ca450a78aa2ee279292bc6f73fe6d1a575d8c9035c8fac36740cc28bd3  sshd partial (14843904 B / ~30304472 B)
sha256  5d6e2d1f138dac8523650b4bfb54905a4b2209c6298bb3384fcd232324801525  sshd partial (14548992 B / ~30304472 B)
sftp    mkdir ./.<19 chữ số>/  rồi upload ./.<19 chữ số>/sshd  (WRITE 32 KiB, 1 request mỗi lần, timeout ~300 s)
hassh   98ddc5604ef6a1006a2b49a58759fbe6   (client SSH-2.0-Go)
c2      discord webhook id 960954050583613549
cred    ubuntu:ubuntu
```

## Việc nên làm tiếp

- [ ] Tìm mẫu đầy đủ trên VirusTotal/MalwareBazaar bằng chuỗi (webhook ID, `xmrig_poolAddr`, `main._rig_config`). Tra bằng hash vô ích vì file bị cắt. Không upload file.
- [ ] Báo webhook cho Discord (Trust & Safety) để vô hiệu kênh báo về. Đây là quyết định của bạn. **Không** gửi request nào tới webhook.
- [x] Tìm hiểu vì sao bot dừng sau khi upload: upload bị timeout ở khoảng 300 giây khi mới được 48–49 %, do mạng; không phải fingerprint (mục trên).
- [ ] (Tùy chọn) Sensor thứ hai gần châu Á để thu được mẫu đầy đủ.
- [ ] (Tùy chọn) Phân tích động trong sandbox cô lập hẳn (VM riêng, không mạng hoặc mạng giả lập) nếu muốn biết pool và ví.
