# Dựng lại honeypot trên AWS (2026-11-25)

VM Azure cũ bị lỗi, dựng lại trên **AWS EC2**. Mentor chạy theo yêu cầu của bạn ("setup lại giúp tôi"), vì user `ubuntu` có sudo NOPASSWD.

## Thông tin VM mới

| | |
|---|---|
| Instance | **t3.small** (2 vCPU, 2 GB RAM), vùng **ap-southeast-2** (Sydney) |
| OS | Ubuntu 24.04.5 LTS, kernel `7.0.0-1018-aws` |
| Đĩa | 38 GB (`/` dùng 6%) |
| User | `ubuntu` (uid 1000), key `~/.ssh/my-ec2-key` (ED25519, `SHA256:4jtJNz…KbTaKI`) |
| Alias SSH | `honeypot` (đã sửa `~/.ssh/config`; VM cũ đổi tên thành `honeypot-azure-old`; có bản sao `~/.ssh/config.bak.20261125-114231`) |

## Khác biệt so với Azure (quan trọng)

| | Azure (VM cũ) | AWS (VM mới) | Hệ quả |
|---|---|---|---|
| Sudo | `azureuser` có mật khẩu | `ubuntu` **NOPASSWD**, **chưa có mật khẩu** (`passwd -S` = `L`) | Phải `sudo passwd ubuntu` **trước khi** bỏ NOPASSWD, không thì mất sudo |
| Secure Boot / lockdown | Bật / `integrity` | **Tắt / `none`** | Kernel nạp được module **không có chữ ký**, nên `modprobe.d` là lớp chặn chính |
| Đường cứu hộ | Serial Console, Run Command (waagent) | **SSM agent (snap)**, EC2 Serial Console, EC2 Instance Connect | **Không gỡ `snapd`**: `amazon-ssm-agent` chạy dưới dạng snap |
| Metadata | IMDS không cần token | **IMDSv2 bắt buộc** (IMDSv1 trả `401`) ✅ | Container cần lấy được token mới gọi được IMDS. Nên đặt **hop limit = 1** trong EC2 để container không lấy được token |
| Quyền cloud | Không có managed identity | **Không có IAM role** (`iam/info` → 404) ✅ | IMDS không có credential để lộ |
| Firewall cloud | NSG | **Security Group** | Cùng bài học: mặc định của wizard là *Anywhere* |
| `udf` | Cần (DVD provisioning) | Không cần (AWS dùng IMDS) | Có thể chặn thêm, chưa làm cho giống VM cũ |
| Package lúc đầu | 667 | 651 | |

## ⚠️ Security Group: lặp lại lỗi của VM cũ

- **sshd cổng 22 đã bị dò từ IP lạ sau khoảng 3,5 phút**: boot lúc `04:27:37`, kết nối lạ đầu tiên lúc `04:31:15`. Trong khoảng 30 phút đầu đã có `60.54.30.x`, `179.51.247.x`.
- `13.239.158.x` là dải của dịch vụ **EC2 Instance Connect** ở Sydney (nếu bạn dùng nút "Connect" trên console).
- Wizard tạo EC2 mặc định có **"Allow SSH traffic from: Anywhere 0.0.0.0/0"**, tương đương bẫy "Allow selected ports" của Azure.
- Cổng **1022 cũng mở được từ máy bạn** ngay khi sshd vừa nghe, nên SG đang cho phép 1022 (hoặc mọi cổng) ít nhất với IP của bạn.
- AWS CLI trên máy bạn có credential **không hợp lệ** (`InvalidClientTokenId`), nên mentor không đọc được SG. **Bạn kiểm tra trên console.**
- sshd đã hardening (chỉ key, `PermitRootLogin no`) nên các lần dò đều vô hại.

## Giai đoạn 1: `bootstrap-host.sh` (2026-11-25 04:44 UTC) ✅

Script: [../01-host-hardening/bootstrap-host.sh](../01-host-hardening/bootstrap-host.sh). Log đầy đủ: `reports/raw/2026-11-25-aws/bootstrap-stage1.log` (gitignore).

```bash
sudo bash ~/honeypot/bootstrap-host.sh
```

| Việc | Kết quả (trích nguyên văn) |
|---|---|
| Múi giờ | `Time zone: UTC (UTC, +0000)` |
| SSH (`sshd -T`) | `port 22`, `port 1022`, `permitrootlogin no`, `passwordauthentication no`, `kbdinteractiveauthentication no` |
| Socket | `0.0.0.0:22`, `0.0.0.0:1022`, `[::]:22`, `[::]:1022`, do `sshd` + `systemd` (PID 1) giữ |
| UFW | `deny (incoming)`, `allow (outgoing)`, `deny (routed)`; allow `22/tcp`, `1022/tcp` (v4 + v6); logging low |
| `apt-mark manual` | `openssh-server ufw rsyslog sudo unattended-upgrades chrony snapd cloud-init` |
| Purge | `fwupd modemmanager multipath-tools open-iscsi lxd-installer open-vm-tools udisks2` (+ `ubuntu-server`) rồi autoremove 57 package |
| Số package | **651 → 586** |
| Chặn module | `showconfig: 18 dòng`; `modprobe -n -v sctp` → `install /bin/false` |
| Group | Đã gỡ `ubuntu` khỏi `lxd`: `groups=1000(ubuntu),4(adm),24(cdrom),27(sudo),30(dip)` |
| Root | `root L` (khóa) |
| Unit lỗi | Không có |

## Việc tiếp theo (theo thứ tự)

1. **Security Group**: bạn quyết định để tạm 22 và 1022 là `0.0.0.0/0`. Cổng 22 mở Anywhere là **đúng thiết kế** (Cowrie). Cổng 1022: TODO giới hạn về dải IP của ISP.
2. ✅ Kiểm tra `ssh -p 1022 honeypot`: vào được.
3. ✅ `--finalize-ssh` (06:5x UTC): sshd chỉ còn `port 1022`; UFW `Rule deleted` (v4 và v6) cho 22.
4. ✅ `~/.ssh/config`: `Port 1022`, đã thử `OK port 1022`.
5. `sudo passwd ubuntu` (bạn tự đặt mật khẩu ngẫu nhiên, lưu trong password manager), rồi `sudo bash ~/honeypot/bootstrap-host.sh --require-sudo-password`.
6. **Thêm passphrase cho key** (hiện key **không có passphrase**): `ssh-keygen -p -f ~/.ssh/my-ec2-key`.
7. (Khuyến nghị) EC2 → Instance → *Modify instance metadata options* → **hop limit = 1**.
8. ✅ Docker 29.10.1 (log: `reports/raw/2026-11-25-aws/install-docker.log`).
9. ✅ Cowrie (docker compose, đã khóa, có persona): [cowrie-aws-deploy-2026-11-25.md](cowrie-aws-deploy-2026-11-25.md).

## Lệnh mentor đã chạy để khảo sát

```bash
ssh -i ~/.ssh/my-ec2-key ubuntu@<IP> '...'
. /etc/os-release; uname -r; nproc; free -h; df -h /
sudo -n true && echo NOPASSWD; snap list; systemctl is-active snap.amazon-ssm-agent.amazon-ssm-agent
sudo sshd -T | grep -E '^(port|passwordauthentication|permitrootlogin|kbdinteractive)'
TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
curl -s -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/          # 401 = IMDSv2 bắt buộc
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/info   # 404 = không có IAM role
cat /sys/kernel/security/lockdown; mokutil --sb-state
sudo passwd -S ubuntu; sudo passwd -S root
aws sts get-caller-identity          # (máy local) InvalidClientTokenId
sudo journalctl -u ssh -o short-iso | grep -E 'Invalid user|Failed|Connection closed'   # IP lạ
```
