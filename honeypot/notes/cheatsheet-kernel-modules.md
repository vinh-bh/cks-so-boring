# Cheat sheet: Kernel module

## 1. Kernel module là gì

Kernel module là **code được nạp vào kernel lúc đang chạy** (file `.ko`), không cần biên dịch lại kernel. Ví dụ: driver, filesystem, giao thức mạng.

- Module chạy ở **ring 0**, cùng không gian với kernel, không có cách ly nào. Một lỗi trong module = lỗi của toàn bộ kernel.
- **Builtin** (`=y` khi build kernel): đã nằm sẵn trong kernel, không thể gỡ hay chặn bằng `modprobe.d`. Ví dụ trên VM này là `squashfs`.
- **Loadable** (`=m`): file `.ko` trong `/lib/modules/$(uname -r)/kernel/`, nạp khi cần.

## 2. Tự nạp module (autoload): nguồn gốc của rủi ro

Kernel **tự gọi `modprobe`** (đường dẫn trong `/proc/sys/kernel/modprobe`) khi có yêu cầu cần tới một module chưa nạp:

| Hành động của process | Kernel tự nạp |
|---|---|
| `socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)` | `sctp` |
| `socket(AF_RDS, ...)` | `rds` (alias `net-pf-21`) |
| `mount -t hfsplus ...` | `hfsplus` |
| Cắm thiết bị USB | `usb-storage` |

**Process không cần là root** để kích hoạt autoload qua `socket()`. Như vậy user thường, hoặc process trong container (nếu seccomp cho phép syscall đó), có thể khiến kernel nạp những module ít người dùng và ít được kiểm tra, rồi khai thác lỗi trong đó.

## 3. Các tầng chặn

| Tầng | Chặn được gì | Không chặn được gì |
|---|---|---|
| `alias net-pf-N off` | Autoload theo họ địa chỉ socket | `modprobe <module>` gõ tay |
| `blacklist <module>` | Autoload **theo alias** (thiết bị, udev) | `modprobe <module>` gõ tay, và module được module khác kéo theo |
| `install <module> /bin/false` | Mọi lần gọi qua `modprobe`, kể cả autoload và gõ tay | `insmod /path/x.ko` (bỏ qua `modprobe.d`) |
| `kernel.modules_disabled=1` | **Mọi lần nạp module**, kể cả `insmod`. Một chiều, chỉ hết khi reboot | |
| Kernel lockdown `integrity` + Secure Boot | Module **không có chữ ký** | Module có chữ ký hợp lệ |
| Container: thiếu `CAP_SYS_MODULE` + seccomp mặc định chặn `init_module` / `finit_module` | Container tự nạp module | Autoload do kernel kích hoạt qua `socket()` |

**Cách thường dùng:** `install /bin/false` + `blacklist` (theo CIS Benchmark).

## 4. Bảng lệnh

```bash
# Xem
lsmod                                   # module đang nạp (đọc /proc/modules), cột "Used by"
lsmod | grep -w sctp
modinfo sctp                            # mô tả, tham số, dependency, chữ ký (signer)
modinfo -n sctp                         # đường dẫn file .ko
ls /sys/module/                         # cả module loadable lẫn builtin có tham số
grep squashfs /lib/modules/$(uname -r)/modules.builtin   # có phải builtin không

# Nạp / gỡ
sudo modprobe sctp                      # nạp kèm dependency, có áp dụng modprobe.d
sudo modprobe -r sctp                   # gỡ (nếu không còn ai dùng)
sudo insmod /path/x.ko                  # nạp thô, BỎ QUA modprobe.d
sudo rmmod sctp                         # gỡ thô

# Kiểm tra cấu hình
sudo modprobe -n -v sctp                # dry-run: modprobe SẼ làm gì
modprobe --showconfig | grep -E 'sctp|usb.storage'      # cấu hình đã gộp từ mọi file
modprobe --show-depends sctp

# Sau khi đổi modprobe.d
sudo update-initramfs -u                # để initramfs (giai đoạn boot sớm) cũng nhận cấu hình
sudo depmod -a                          # chỉ khi thêm hoặc xóa file .ko

# Log
journalctl -k | grep -i module
```

## 5. File và thư mục

| Đường dẫn | Vai trò |
|---|---|
| `/etc/modprobe.d/*.conf` | Cấu hình của admin: `blacklist`, `install`, `alias`, `options`, `softdep` |
| `/usr/lib/modprobe.d/` | Cấu hình của package. **Đừng sửa**; ghi đè bằng file cùng tên trong `/etc/` |
| `/etc/modules-load.d/*.conf` | Module **luôn nạp lúc boot** (ngược với chặn) |
| `/lib/modules/$(uname -r)/` | File `.ko`, `modules.dep`, `modules.alias`, `modules.builtin` |
| `/proc/sys/kernel/modules_disabled` | `1` = khóa nạp module tới khi reboot |
| `/proc/sys/kernel/modprobe` | Chương trình kernel gọi khi autoload |
| `/sys/kernel/security/lockdown` | Chế độ lockdown hiện tại |

## 6. Bẫy cần nhớ (cho dự án honeypot trên Azure)

1. **Không chặn `udf`** (Azure đưa dữ liệu provisioning qua DVD ảo `/dev/sr0` định dạng UDF), **`overlay`** (Docker cần), và **`vfat`** (`/boot/efi`), dù một số bản CIS có liệt kê chúng.
2. **Module builtin không chặn được bằng `modprobe.d`.** Kiểm tra `modules.builtin` trước.
3. **`blacklist` một mình là chưa đủ.** Phải có `install ... /bin/false`.
4. **Chặn xong phải gỡ module đang nạp** (`modprobe -r`). Cấu hình chỉ ngăn lần nạp sau.
5. **Chạy `update-initramfs -u`** để module không lọt vào lúc boot sớm.
6. **`modules_disabled=1` là một chiều.** Bật quá sớm sẽ làm Tracee, Falco, Docker (cần `overlay`, `br_netfilter`, `veth`...) không nạp được module cần thiết.
7. **Container dùng chung kernel với host.** Mọi module đang nạp trên host đều là bề mặt tấn công mà container chạm tới được.

## 7. Liên hệ CKS

- Domain **System Hardening**, bài *Restrict Kernel Modules*.
- Dạng bài thường gặp: chặn module trên node (`blacklist` + `install /bin/false`), kiểm tra bằng `lsmod` và `modprobe -n -v`.
- CIS Benchmark mục 1.1.1.x (filesystem hiếm) và 3.x (giao thức mạng hiếm). `kube-bench` không kiểm tra phần này; Lynis thì có.
