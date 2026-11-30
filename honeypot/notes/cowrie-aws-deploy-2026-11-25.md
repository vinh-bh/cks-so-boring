# Cowrie trên AWS: docker compose + chống nhận diện honeypot (2026-11-25)

Mentor triển khai theo yêu cầu của bạn ("cài cowrie docker compose đi, cấu hình tránh check honeypot"). Lần triển khai này gộp:
- **T2.2** (khóa container): làm hết các bước 1–6;
- **T2.5** (egress): làm một phần, gồm rule `DOCKER-USER` bền qua reboot;
- **mức 1 chống fingerprint** trong roadmap.

Đây là **thí nghiệm B**: Cowrie đã khóa và mở ra Internet.

## Kiến trúc

```
Internet ──SG:22──> host:22 ──DNAT (bỏ qua UFW)──> br-cowrie 172.30.99.0/24 ──> cowrie:2222 (uid 999, ro, cap 0)
Bạn ─────SG:1022──> sshd thật (chỉ key)
cowrie ──egress──> Internet: cho phép (để tải malware)
       ──X──────> 169.254.0.0/16 (IMDS), 10/8, 172.16/12 (VPC), 192.168/16, 100.64/10, tcp/25
```

## File (trong repo: `02-cowrie/`, trên VM: `/opt/cowrie/`)

| File | Vai trò |
|---|---|
| [docker-compose.yml](../02-cowrie/docker-compose.yml) | Image pin theo digest, `22:2222`, khóa đủ kiểu T2.2, mạng `br-cowrie`, DNS công cộng |
| [etc/cowrie.cfg](../02-cowrie/etc/cowrie.cfg) | Chỉ chứa khóa khác `.dist`: cipher/MAC/compression giống OpenSSH 9.6, tắt telnet, trỏ tới persona |
| [etc/userdb.txt](../02-cowrie/etc/userdb.txt) | Chỉ nhận vài mật khẩu yếu (**file phải là ASCII**) |
| [persona/build-persona.sh](../02-cowrie/persona/build-persona.sh) | Lấy dữ liệu **thật** của host, đổi IP/hostname thành giá trị giả, rồi sinh `persona/out/` |
| [persona/make-fs.py](../02-cowrie/persona/make-fs.py) | Sửa `fs.pickle` mặc định, chạy **bên trong** image Cowrie với `--network none --cap-drop ALL --read-only` |
| [persona/collect-ps.py](../02-cowrie/persona/collect-ps.py) | `ps` của host chuyển sang `ps.json`, bỏ Docker, Cowrie và phiên quản trị |
| [egress/cowrie-egress.sh](../02-cowrie/egress/cowrie-egress.sh) + [`.service`](../02-cowrie/egress/cowrie-egress.service) | Rule `DOCKER-USER`, chạy lại mỗi khi Docker khởi động (`PartOf=docker.service`) |
| [deploy-cowrie.sh](../02-cowrie/deploy-cowrie.sh) | Chạy tất cả theo thứ tự, idempotent |

Persona là **Ubuntu 24.04.5 trên EC2 t3.small**, hostname `ip-172-31-9-37`, IP giả `172.31.9.37`. Ý tưởng là **sao chép từ máy thật** thay vì tự bịa số liệu. Vì mọi chi tiết đều lấy từ cùng một máy, chúng tự khớp với nhau: banner SSH, `uname`, `/proc/version`, `dmesg`, CPU 8259CL, RAM 2 GB, motd của Ubuntu và AWS.

## Dấu vết mặc định đã xử lý

| Bot kiểm tra | Mặc định của Cowrie (lộ) | Bây giờ |
|---|---|---|
| Hostname, prompt | `svr04` | `ip-172-31-9-37` (kiểu tên EC2) |
| User trong `/etc/passwd`, `/home` | `phil` ("Phil California") | `ubuntu`, có `.ssh/authorized_keys` (key vứt đi) |
| `/etc/hosts` | `nas3` | file của host |
| `/etc/group` | `vboxsf` (VirtualBox) | file của host (bỏ `docker`) |
| `/etc/shadow` | hash nổi tiếng, ngày 15800 (2013) | cấu trúc thật, **hash giả** của mật khẩu ngẫu nhiên |
| `/etc/os-release` | **không có** | Ubuntu 24.04.5 LTS |
| Banner SSH và `ssh -V` | `OpenSSH_9.2p1 Debian…` và `OpenSSH_7.9p1` (**không khớp nhau**) | cùng `OpenSSH_9.6p1 Ubuntu-3ubuntu13.20` |
| Cipher và MAC chào | có `3des-cbc`, `cast128-cbc`, `hmac-md5` (OpenSSH 9 không còn) | `aes*-ctr`, `hmac-sha2-*`, `hmac-sha1` |
| `uname -a`, `/proc/version` | Debian 6.1.0-21 | kernel thật `7.0.0-1018-aws` |
| `dmesg` | **Linux 2.6.26 lenny, năm 2009** | `dmesg` thật của host (đã bỏ log UFW, MAC, Docker) |
| `/proc/cpuinfo`, `lscpu` | E5-2680 v4 | Xeon Platinum 8259CL (như t3.small) |
| `free`, `/proc/meminfo` | 4 GB, có swap | 1905 MB, không swap (như host) |
| `ps` | VBoxService, exim4, mysqld, ejabberd, nginx | 112 tiến trình thật (systemd, snapd, amazon-ssm-agent…) |
| `ifconfig`, `netstat` | IP container `172.x` (Docker) | `172.31.9.37` (`internet_facing_ip`) |
| Mật khẩu ngẫu nhiên | **được nhận** (`root:x:*`) | **bị từ chối**, chỉ nhận 7 mật khẩu yếu |
| motd lúc đăng nhập | motd của Debian | motd của Ubuntu và AWS (đã bỏ dòng ngày giờ, vì file tĩnh sẽ "đóng băng" ngày) |
| `/proc/1/cgroup`, `/.dockerenv` | trống | `0::/init.scope`; không có `/.dockerenv` |
| `ls -l` | ngày 2013 và 2024 lẫn lộn | mtime thật của host (684 node), phần còn lại là ngày build AMI |
| `perl5.36.0` | Debian 12 | `perl5.38.2` |

Những thứ **Cowrie 3.1.8 đã tự xử lý được**: `$((19+23))` → `42`, `$(…)`, `set --`, `/proc/self/stat`, `echo -e "\x6F\x6B"`.

## Dấu vết CÒN LẠI (không sửa được bằng cấu hình)

1. **Danh sách KEX của Twisted** khác OpenSSH 9.6: có `mlkem768x25519-sha256` (OpenSSH chỉ có từ 9.9) và `diffie-hellman-group14-sha1`, nhưng thiếu `sntrup761x25519`, `chacha20-poly1305`, các MAC `*-etm`. Fingerprint **HASSH-server** vì thế khác OpenSSH thật. Cowrie không có tùy chọn `kex`.
2. **So sánh chéo hai cổng:** cổng 1022 (OpenSSH thật) và cổng 22 (Cowrie) có **cùng banner nhưng khác KEX**. Một scanner so sánh hai cổng sẽ thấy ngay. Đây là **lý do thứ hai để giới hạn 1022 trong Security Group** (lý do đầu tiên là phòng thủ nhiều lớp).
3. Shell giả lập: lệnh lạ, pipe phức tạp, script dài, hay file vừa tải về mà không chạy được đều lộ. Muốn shell thật thì cần mức 2, tức thí nghiệm C (proxy sang gVisor, T2.7).
4. `ifconfig` in theo định dạng net-tools cũ, MAC ngẫu nhiên. `/proc/meminfo` và các con số trong motd là ảnh chụp tĩnh.
5. `uptime` là `37 days`, do Cowrie tự giả lập.

## Lệnh đã chạy

```bash
# Máy local -> VM
scp 01-host-hardening/bootstrap-host.sh 02-cowrie/install-docker.sh 02-cowrie/check-posture.sh honeypot:~/honeypot/
ssh honeypot 'sudo bash ~/honeypot/bootstrap-host.sh --finalize-ssh'     # bỏ cổng 22 của sshd thật và rule UFW 22
# ~/.ssh/config: Host honeypot -> Port 1022 (đã thử: OK port 1022)
ssh honeypot 'sudo bash ~/honeypot/install-docker.sh'                    # log: reports/raw/2026-11-25-aws/install-docker.log
scp -r docker-compose.yml deploy-cowrie.sh etc persona egress honeypot:~/honeypot/cowrie/
ssh honeypot 'sudo bash ~/honeypot/cowrie/deploy-cowrie.sh'              # log: reports/raw/2026-11-25-aws/deploy-cowrie.log

# Khảo sát image (distroless, KHÔNG có /bin/sh, nên chạy python trong image)
sudo docker image inspect cowrie/cowrie:latest --format '{{index .RepoDigests 0}} | User={{.Config.User}} | WD={{.Config.WorkingDir}} | Vol={{json .Config.Volumes}}'
sudo docker run --rm -v ~/cowrie-ref/probe.py:/p.py:ro cowrie/cowrie@sha256:115ed9b6… /p.py

# Đóng vai kẻ tấn công từ chính VM (SSH_ASKPASS để nhập mật khẩu)
SSH_ASKPASS=$ask SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w ssh -p 22 -o PubkeyAuthentication=no -o PreferredAuthentications=password root@127.0.0.1 'uname -a; …'
ssh -vv -p 22 -o BatchMode=yes x@127.0.0.1 2>&1 | grep -E 'remote software|KEX algorithms|ciphers stoc'

# Egress từ trong container
sudo docker exec cowrie /cowrie/cowrie-env/bin/python3 -c 'import urllib.request …'
sudo bash ~/honeypot/check-posture.sh cowrie
```

## Output (nguyên văn, đã cắt bớt)

**Docker** (`install-docker.sh`):
```
Fingerprint khớp: 9DC858229FC7DD38854AE2D88D81803C0EBFCD88
OK: ubuntu không có trong group docker
Client 29.10.1 / Server 29.10.1
LoggingDriver=json-file LiveRestore=true
name=apparmor,profile=default
name=seccomp,profile=builtin
name=cgroupns
name=no-new-privileges
```

**Image:** `cowrie/cowrie@sha256:115ed9b682dce64a112d6185dcd64c94969599e5b63f13c3e85927a9b2f0292f`, Cowrie **3.1.8**, Twisted 26.10.0, Python 3.13.5. Digest này **khác** digest trên Azure (`e7c4b4fe…`), vì tag `latest` đã đổi.

**Persona:**
```
ps: 112 tiến trình
removed /home/phil
embedded 32 files
mtime from host: 684
wrote /out/fs.pickle 1254965 bytes
COWRIE_SHELL_KERNEL_VERSION='7.0.0-1018-aws'
COWRIE_SSH_VERSION='SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20'
```

**Kẻ tấn công nhìn thấy:**
```
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha1,ext-info-s
debug2: ciphers stoc: aes128-ctr,aes192-ctr,aes256-ctr
---random-pw
root@127.0.0.1: Permission denied (publickey,password).
---good (P@ssw0rd)
Linux ip-172-31-9-37 7.0.0-1018-aws #19~24.04.1-Ubuntu SMP PREEMPT Thu Nov 12 17:17:32 UTC 2026 x86_64 GNU/Linux
PRETTY_NAME="Ubuntu 24.04.5 LTS"
drwxr-x--- 1 ubuntu ubuntu 4096 2026-09-06 14:29 ubuntu
model name	: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz
Mem:            1905         555         187           2        1360        1350
          inet addr:172.31.9.37  Bcast:172.31.9.255  Mask:255.255.255.0
0                                   # ps aux | grep -ciE "vbox|exim|mysql|ejabberd"
OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024
42                                  # echo $((19+23))
subshell-ok
arg2=b
ls: cannot access '/.dockerenv': No such file or directory
0::/init.scope
Welcome to Ubuntu 24.04.5 LTS (GNU/Linux 7.0.0-1018-aws x86_64)
root@ip-172-31-9-37:~#
```

**Tư thế container** (`check-posture.sh cowrie`):
```
User           = 999:999
ReadonlyRootfs = true
CapDrop        = [ALL]
SecurityOpt    = [no-new-privileges:true]
Tmpfs          = {"/tmp":"rw,noexec,nosuid,nodev,size=64m"}
CapEff:	0000000000000000
CapBnd:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
docker-default (enforce)
memory.max       = 536870912
memory.swap.max  = 0
pids.max         = 200
cpu.max          = 50000 100000
GID 999 → systemd-journal:x:999:
overlay / overlay ro
```

**Egress từ trong container:**
```
http://169.254.169.254/latest/meta-data/ -> BLOCKED/ERR URLError <urlopen error timed out>
http://172.31.0.2/ -> BLOCKED/ERR URLError <urlopen error timed out>
https://example.com/ -> 200
dns: 104.20.23.154
COWRIE-EGRESS-DROP IN=br-cowrie OUT=ens5 … SRC=172.30.99.2 DST=172.31.0.2 … DPT=80 SYN
```

**Cổng trên host:** `0.0.0.0:22` là `docker-proxy` (Cowrie), `0.0.0.0:1022` là `sshd`. sshd thật đã rời cổng 22.

## Lỗi gặp và cách sửa

| Lỗi | Nguyên nhân | Sửa |
|---|---|---|
| `build-persona.sh` thoát với `rc=141` | `dmesg \| … \| head -400`: `head` đóng pipe sớm nên `dmesg` nhận SIGPIPE, và `set -o pipefail` coi đó là lỗi | Dùng `awk 'NR<=400'` (đọc hết input) |
| Đăng nhập đúng mật khẩu vẫn bị `Permission denied` | `UnicodeDecodeError: 'ascii' codec`: Cowrie đọc `userdb.txt` bằng ASCII, mà comment tiếng Việt có dấu | Viết comment bằng ASCII. **Đọc log trước khi đoán** |
| `docker run … /bin/sh` báo `no such file` | Image Cowrie là **distroless** (không có shell) | Chạy `python3` của image với script mount vào. Distroless cũng là một lớp phòng thủ: kẻ thoát khỏi Cowrie không có shell để dùng |

## Câu hỏi cho bạn (T2.2 và T2.5)

1. Vì sao `dns: [1.1.1.1, 9.9.9.9]` lại cần thiết khi đã chặn `172.16.0.0/12`? Nếu dùng resolver của VPC thì phải mở thêm rule gì, và rule đó lộ ra điều gì?
2. Rule `ESTABLISHED,RELATED -j RETURN` đứng **đầu** chain. Nếu chuyển nó xuống cuối thì kết nối SSH từ Internet vào Cowrie có bị ảnh hưởng không? Vì sao?
3. `PartOf=docker.service` dùng để làm gì? Thử `sudo systemctl restart docker` rồi xem `iptables -S DOCKER-USER`.
4. GID 999 của container trùng `systemd-journal` trên host. Trong cấu hình này, điều đó có nguy hiểm không? Khi nào thì nguy hiểm? (Gợi ý: volume và bind mount.)
5. Persona sao chép kernel thật của host. Lợi và hại là gì? (Gợi ý: nếu kẻ tấn công tìm được exploit cho kernel `7.0.0-1018-aws` thì sao?)
6. Vì sao `make-fs.py` chạy trong image Cowrie với `--network none --cap-drop ALL --read-only`, chứ không chạy thẳng trên host?

## TODO

- [ ] **Security Group: giới hạn 1022 về dải IP của bạn**. Bây giờ có thêm lý do: so sánh KEX giữa hai cổng sẽ làm lộ honeypot.
- [ ] EC2: IMDS **hop limit = 1** (lớp thứ hai, bên cạnh rule `DOCKER-USER`)
- [ ] Sau 24 giờ: thống kê `cowrie.json` (số IP, tỉ lệ đăng nhập thành công, lệnh), so sánh với thí nghiệm A
- [ ] Theo dõi: có bot nào thử mật khẩu ngẫu nhiên rồi bỏ đi không (dấu hiệu bot kiểm tra honeypot)
- [ ] Nhóm việc sau: seccomp (T2.3) và AppArmor (T2.4) riêng cho Cowrie; Falco (giai đoạn 3)
