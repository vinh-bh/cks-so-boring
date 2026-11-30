# Cheat sheet: Quyền file, SUID/SGID, sticky bit, capabilities

## 1. Nền tảng: quyền file cơ bản

```
-rwxr-xr--  1  alice  dev  ...  script.sh
│└┬┘└┬┘└┬┘      │      │
│ │  │  │       │      └─ group sở hữu
│ │  │  │       └──────── user sở hữu (owner)
│ │  │  └─ other: r-- (người khác: chỉ đọc)
│ │  └──── group: r-x (thành viên nhóm dev: đọc + chạy)
│ └─────── owner: rwx (alice: đọc + ghi + chạy)
└───────── loại file: - file thường, d thư mục, l symlink
```

| Ký hiệu | Số | Với file | Với thư mục |
|---|---|---|---|
| `r` | 4 | Đọc nội dung | Liệt kê tên file bên trong |
| `w` | 2 | Sửa nội dung | Tạo, xóa, đổi tên file bên trong |
| `x` | 1 | Chạy | Đi vào (`cd`), truy cập file bên trong |

Ví dụ: `chmod 754` = `rwx r-x r--`.

## 2. Process chạy với danh tính nào

Mỗi process có nhiều loại UID (tương tự với GID):

| Loại | Ý nghĩa |
|---|---|
| **Real UID (RUID)** | *Ai* thực sự khởi chạy process |
| **Effective UID (EUID)** | Kernel dùng UID này để **kiểm tra quyền** |
| **Saved UID** | Chỗ cất EUID cũ để process có thể tạm hạ quyền rồi lấy lại |

Bình thường RUID = EUID = user đã gõ lệnh. Ba bit đặc biệt dưới đây làm thay đổi điều đó.

```bash
id                          # uid=1000(azureuser) ... euid chỉ hiện khi khác uid
cat /proc/self/status | grep -E '^(Uid|Gid)'   # Uid: real effective saved fs
```

## 3. Ba bit đặc biệt

| Bit | Số | Hiển thị | Với file chạy được | Với thư mục |
|---|---|---|---|---|
| **SUID** | 4000 | `rws` ở owner | Process chạy với **EUID = chủ file** | (không có tác dụng) |
| **SGID** | 2000 | `rws` ở group | Process chạy với **EGID = group của file** | File mới tạo bên trong **thừa hưởng group của thư mục** |
| **Sticky** | 1000 | `rwt` ở other | (không còn dùng) | Chỉ **chủ file** mới xóa hoặc đổi tên được file của mình |

**Chữ hoa:** `S` / `T` nghĩa là bit đặc biệt đã bật nhưng **không có `x`** bên dưới, tức là gần như vô nghĩa và thường là cấu hình sai.

### SUID: ví dụ `passwd`

```
-rwsr-xr-x 1 root root /usr/bin/passwd
```

- Mật khẩu nằm trong `/etc/shadow`, mà file này **chỉ root đọc và ghi được**.
- Nhưng user thường vẫn tự đổi được mật khẩu của mình. Đó là nhờ SUID:
  ```
  azureuser chạy passwd → RUID=1000 (azureuser), EUID=0 (root, vì chủ file là root)
                        → kernel thấy EUID=0 → cho phép ghi /etc/shadow
  ```
- An toàn chỉ khi **code của `passwd` tự giới hạn mình**: dùng RUID để biết "ai đang gọi", và chỉ cho đổi mật khẩu của chính người đó.
- 👉 **Rủi ro:** chương trình SUID root có lỗi (tràn bộ đệm, cho chạy lệnh khác, đọc file tùy ý...) thì kẻ tấn công chạy được code với EUID=0, tức là **root**.

### SGID: ví dụ `crontab`, `ssh-agent`

```
-rwxr-sr-x 1 root crontab /usr/bin/crontab
```

- `crontab` chạy với EGID=`crontab`, nên ghi được vào `/var/spool/cron/crontabs/` (chỉ group `crontab` ghi được), mà **không cần root**. Quyền hẹp hơn SUID root rất nhiều.
- `ssh-agent` có SGID `_ssh` vì một lý do khác: kernel **không cho ptrace** (đọc bộ nhớ) một process đã đổi danh tính qua SUID/SGID. Nhờ vậy, process khác cùng user không đọc được private key đang nằm trong bộ nhớ của agent. Đây là SGID dùng **để bảo vệ**.

**SGID trên thư mục** (thư mục dùng chung của nhóm):

```bash
mkdir /srv/team && chgrp dev /srv/team && chmod 2775 /srv/team
# file ai tạo trong /srv/team cũng thuộc group dev
```

### Sticky bit: ví dụ `/tmp`

```
drwxrwxrwt 1 root root /tmp
```

- Ai cũng ghi được vào `/tmp` (`rwx` cho other).
- Nhưng nhờ `t`, **user A không xóa được file của user B**. Không có sticky bit, ai cũng có thể xóa hoặc thay file tạm của người khác.

### Lệnh

```bash
chmod u+s file      # bật SUID      (= chmod 4755 file)
chmod g+s file      # bật SGID      (= chmod 2755 file)
chmod +t dir        # bật sticky    (= chmod 1777 dir)
chmod u-s file      # tắt SUID (⚠️ không bền qua nâng cấp package)

find / -xdev -perm -4000 -type f 2>/dev/null   # tìm SUID
find / -xdev -perm -2000 -type f 2>/dev/null   # tìm SGID
find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null   # thư mục ai cũng ghi được mà THIẾU sticky (nguy hiểm)
```

## 4. Linux capabilities: chia nhỏ quyền root

**Vấn đề của SUID:** chỉ có hai mức, hoặc là user thường, hoặc là **toàn quyền root**. `ping` chỉ cần gửi gói ICMP (raw socket), nhưng có SUID root thì nó có quyền làm *mọi thứ*.

**Giải pháp:** từ kernel 2.2, quyền root được chia thành khoảng **40 capability** nhỏ. Process chỉ nhận đúng phần nó cần.

| Capability | Cho phép | Ví dụ dùng |
|---|---|---|
| `CAP_NET_RAW` | Tạo raw socket | `ping`, `mtr` |
| `CAP_NET_BIND_SERVICE` | Bind cổng < 1024 | Web server không chạy root |
| `CAP_NET_ADMIN` | Cấu hình mạng, iptables | `ip`, `iptables` |
| `CAP_CHOWN` | Đổi chủ file bất kỳ | |
| `CAP_DAC_OVERRIDE` | **Bỏ qua mọi kiểm tra quyền đọc/ghi/chạy** | Gần như root với file |
| `CAP_SETUID` / `CAP_SETGID` | Đổi UID/GID tùy ý | Gần như root |
| `CAP_SYS_PTRACE` | ptrace process khác | Debugger. Cho phép đọc bộ nhớ process khác |
| `CAP_SYS_MODULE` | Nạp kernel module | Bằng root hoàn toàn |
| **`CAP_SYS_ADMIN`** | Hàng trăm thao tác: `mount`, namespace, BPF... | **"Root mới"**. Có nó thì gần như thoát container được |

### Capability trên file

```
$ getcap /usr/bin/ping
/usr/bin/ping cap_net_raw=ep
```

- `e` = **effective**: bật ngay khi chạy.
- `p` = **permitted**: được phép dùng.
- `i` = **inheritable**: truyền qua `execve`.
- `cap_net_raw=ep`: khi chạy, `ping` có **đúng một quyền** là raw socket. Có lỗi trong `ping` thì kẻ tấn công cũng chỉ có raw socket, không có root.

### Capability của process

```bash
grep Cap /proc/self/status         # CapInh, CapPrm, CapEff, CapBnd, CapAmb (dạng hex)
capsh --decode=0000003fffffffff    # giải mã hex thành danh sách capability
```

| Tập | Ý nghĩa |
|---|---|
| `CapEff` | **Đang dùng được ngay** |
| `CapPrm` | Có quyền bật lên |
| `CapBnd` | **Bounding set**: trần tối đa. Không bao giờ vượt qua được, kể cả qua SUID |
| `CapAmb` | Ambient: tự truyền xuống chương trình con |

### Lệnh

```bash
getcap -r / 2>/dev/null                    # tìm file có capability
sudo setcap cap_net_raw=ep /path/bin       # gán
sudo setcap -r /path/bin                   # gỡ
capsh --print                              # capability của shell hiện tại
```

## 5. Các cơ chế làm SUID mất tác dụng

| Cơ chế | Tác dụng | Dùng ở đâu |
|---|---|---|
| Mount `nosuid` | Kernel **bỏ qua** bit SUID/SGID và file capability trên filesystem đó | `/tmp`, `/dev/shm`, volume của container |
| **`no-new-privileges`** (`prctl PR_SET_NO_NEW_PRIVS`) | Process và **mọi con cháu** không bao giờ tăng quyền qua `execve` được nữa. SUID và file capability bị vô hiệu | `docker run --security-opt no-new-privileges`, systemd `NoNewPrivileges=yes` |
| Bounding set rỗng | Không capability nào vượt được trần | `docker run --cap-drop=ALL` |
| User namespace | "root" trong container ánh xạ thành user thường ngoài host | `userns-remap` (T2.0) |

👉 **Giai đoạn 2:** Cowrie chạy với `--cap-drop=ALL` + `no-new-privileges`. Kể cả image có binary SUID root, kẻ tấn công chạy nó cũng không lên được root.

## 6. Liên hệ: kẻ tấn công nhìn SUID thế nào

```bash
# Trinh sát sau khi vào được máy
find / -perm -4000 -type f 2>/dev/null
getcap -r / 2>/dev/null
sudo -l
```

Rồi đối chiếu với **GTFOBins**. Ví dụ, nếu `find` có SUID root thì `find . -exec /bin/sh -p \;` cho ra shell root.

**Cài cửa sau:** `cp /bin/bash /tmp/.x && chmod u+s /tmp/.x`, sau đó lúc nào cũng chạy `/tmp/.x -p` để lên root. Đây là hành vi mà Falco và Tracee phải bắt được: `chmod` hoặc `fchmodat` với mode có bit 4000.

## 7. Liên hệ CKS

- *Linux Capabilities*: `securityContext.capabilities.drop: ["ALL"]`, `add: ["NET_BIND_SERVICE"]`.
- *Privilege Escalation*: `securityContext.allowPrivilegeEscalation: false` chính là **`no-new-privileges`** trong Kubernetes.
- `runAsNonRoot`, `readOnlyRootFilesystem`, Pod Security Standards (restricted) đều dựa trên các khái niệm trên.
