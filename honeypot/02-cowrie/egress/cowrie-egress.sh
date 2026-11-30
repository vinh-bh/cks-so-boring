#!/usr/bin/env bash
# Egress ALLOWLIST cho container Cowrie (bridge br-cowrie). T2.5.
#
# Vì sao ở DOCKER-USER: traffic container đi qua FORWARD; Docker nhảy vào DOCKER-USER TRƯỚC mọi
# rule của nó và không bao giờ ghi đè chain này. UFW không thấy traffic này (DNAT/FORWARD).
# Traffic của chính host (OUTPUT: apt, SSM...) không đi qua FORWARD nên không bị ảnh hưởng.
#
# Cowrie chỉ tạo kết nối ra khi giả lập wget/curl/ftpget (tải mẫu malware thật).
# SSH port-forward (direct-tcpip) KHÔNG ra mạng: forward_redirect=false, forward_tunnel=false
# → FakeForwardingChannel chỉ ghi log. Nên chính sách ở đây là:
#   1. trả lời cho kết nối đã có (SSH vào từ Internet)       → cho qua
#   2. mọi dải private/link-local/CGNAT/multicast (IMDS, VPC) → LOG + DROP
#   3. DNS chỉ tới 2 resolver khai trong docker-compose        → cho qua (chặn DNS tunnel ra chỗ khác)
#   4. SMTP 25/465/587                                         → LOG + DROP (spam)
#   5. TCP mới ra Internet, tối đa 30/phút (burst 30)          → cho qua (đủ cho wget, không đủ để làm bot)
#   6. còn lại (UDP khác, ICMP, TCP vượt hạn mức)              → LOG + DROP
#   7. container -> CHÍNH HOST (IP gateway 172.30.99.1, IP VPC của host...)  → LOG + DROP
#      Gói tới IP của host đi chain INPUT, KHÔNG qua FORWARD/DOCKER-USER. Thiếu rule này thì
#      RCE trong Cowrie chạm được sshd quản trị :1022 và mọi dịch vụ host đang nghe.
#   8. IPv6 từ br-cowrie                                      → DROP (mạng Docker không bật IPv6; phòng hờ)
#
# Atomic + idempotent: iptables-restore --noflush thay toàn bộ chain COWRIE-EGRESS trong 1 commit,
# không có khoảnh khắc chain rỗng. Chạy lại bao nhiêu lần cũng được.
set -euo pipefail
BR=br-cowrie
DNS="1.1.1.1,9.9.9.9"          # phải khớp "dns:" trong docker-compose.yml
RATE="30/minute"; BURST=30

# Dọn rule kiểu cũ (bản đầu của script chèn thẳng vào DOCKER-USER, tag cowrie-egress)
iptables -N DOCKER-USER 2>/dev/null || true
while read -r rule; do eval "iptables ${rule/-A /-D }"; done \
  < <(iptables -S DOCKER-USER | grep -- '--comment cowrie-egress' | grep -v -- '-j COWRIE-EGRESS' || true)

iptables-restore --noflush <<EOF
*filter
:COWRIE-EGRESS - [0:0]
:COWRIE-DROP - [0:0]
-A COWRIE-DROP -m limit --limit 10/min --limit-burst 10 -j LOG --log-prefix "COWRIE-EGRESS-DROP " --log-level 4
-A COWRIE-DROP -j DROP
-A COWRIE-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A COWRIE-EGRESS -m conntrack --ctstate INVALID -j DROP
-A COWRIE-EGRESS -d 0.0.0.0/8 -j COWRIE-DROP
-A COWRIE-EGRESS -d 10.0.0.0/8 -j COWRIE-DROP
-A COWRIE-EGRESS -d 100.64.0.0/10 -j COWRIE-DROP
-A COWRIE-EGRESS -d 127.0.0.0/8 -j COWRIE-DROP
-A COWRIE-EGRESS -d 169.254.0.0/16 -j COWRIE-DROP
-A COWRIE-EGRESS -d 172.16.0.0/12 -j COWRIE-DROP
-A COWRIE-EGRESS -d 192.168.0.0/16 -j COWRIE-DROP
-A COWRIE-EGRESS -d 224.0.0.0/3 -j COWRIE-DROP
-A COWRIE-EGRESS -d $DNS -p udp --dport 53 -j RETURN
-A COWRIE-EGRESS -d $DNS -p tcp --dport 53 -j RETURN
-A COWRIE-EGRESS -p tcp -m multiport --dports 25,465,587 -j COWRIE-DROP
-A COWRIE-EGRESS -p tcp --syn -m conntrack --ctstate NEW -m hashlimit --hashlimit-upto $RATE --hashlimit-burst $BURST --hashlimit-mode srcip --hashlimit-name cowrie-egress -j RETURN
-A COWRIE-EGRESS -j COWRIE-DROP
COMMIT
EOF

# Nhảy vào chain ở ĐẦU DOCKER-USER (chỉ thêm nếu chưa có)
J=(-i "$BR" -m comment --comment cowrie-egress -j COWRIE-EGRESS)
iptables -C DOCKER-USER "${J[@]}" 2>/dev/null || iptables -I DOCKER-USER 1 "${J[@]}"

# Container -> host (INPUT). Giữ ESTABLISHED: docker-proxy (host) nói chuyện với container
# cho kết nối từ 127.0.0.1:22 vào; trả lời của container đi vào INPUT qua br-cowrie.
iptables-restore --noflush <<EOF
*filter
:COWRIE-INPUT - [0:0]
-A COWRIE-INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A COWRIE-INPUT -m limit --limit 10/min --limit-burst 10 -j LOG --log-prefix "COWRIE-TO-HOST-DROP " --log-level 4
-A COWRIE-INPUT -j DROP
COMMIT
EOF
JI=(-i "$BR" -m comment --comment cowrie-egress -j COWRIE-INPUT)
iptables -C INPUT "${JI[@]}" 2>/dev/null || iptables -I INPUT 1 "${JI[@]}"

# ---- Dashboard (05-dashboard): cloudflared ở br-dash-ext chỉ cần DNS + 443/tcp + 7844 tcp/udp tới Cloudflare.
# br-dash-int là network internal (không route ra ngoài); vẫn chặn nó chạm host cho chắc.
iptables-restore --noflush <<EOF
*filter
:DASH-EGRESS - [0:0]
-A DASH-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A DASH-EGRESS -m conntrack --ctstate INVALID -j DROP
-A DASH-EGRESS -d 0.0.0.0/8 -j COWRIE-DROP
-A DASH-EGRESS -d 10.0.0.0/8 -j COWRIE-DROP
-A DASH-EGRESS -d 100.64.0.0/10 -j COWRIE-DROP
-A DASH-EGRESS -d 127.0.0.0/8 -j COWRIE-DROP
-A DASH-EGRESS -d 169.254.0.0/16 -j COWRIE-DROP
-A DASH-EGRESS -d 172.16.0.0/12 -j COWRIE-DROP
-A DASH-EGRESS -d 192.168.0.0/16 -j COWRIE-DROP
-A DASH-EGRESS -d 224.0.0.0/3 -j COWRIE-DROP
-A DASH-EGRESS -d $DNS -p udp --dport 53 -j RETURN
-A DASH-EGRESS -d $DNS -p tcp --dport 53 -j RETURN
-A DASH-EGRESS -p tcp -m multiport --dports 443,7844 -j RETURN
-A DASH-EGRESS -p udp --dport 7844 -j RETURN
-A DASH-EGRESS -j COWRIE-DROP
COMMIT
EOF
for br in br-dash-ext br-dash-int; do
  # Bỏ qua lưu lượng TRONG cùng bridge (cloudflared → dashboard:8080 đi FORWARD -i br-dash-int -o br-dash-int).
  # Dọn bản cũ thiếu "! -o" (lần deploy đầu làm 502).
  iptables -D DOCKER-USER -i "$br" -m comment --comment cowrie-egress -j DASH-EGRESS 2>/dev/null || true
  JD=(-i "$br" ! -o "$br" -m comment --comment cowrie-egress -j DASH-EGRESS)
  iptables -C DOCKER-USER "${JD[@]}" 2>/dev/null || iptables -I DOCKER-USER 1 "${JD[@]}"
  JI=(-i "$br" -m comment --comment cowrie-egress -j COWRIE-INPUT)
  iptables -C INPUT "${JI[@]}" 2>/dev/null || iptables -I INPUT 1 "${JI[@]}"
done

# IPv6: chặn hết từ br-cowrie (nếu Docker có tạo chain DOCKER-USER cho ip6tables)
if ip6tables -L DOCKER-USER -n >/dev/null 2>&1; then
  J6=(-i "$BR" -m comment --comment cowrie-egress -j DROP)
  ip6tables -C DOCKER-USER "${J6[@]}" 2>/dev/null || ip6tables -I DOCKER-USER 1 "${J6[@]}"
fi

iptables -S DOCKER-USER; iptables -S COWRIE-EGRESS; iptables -S INPUT 1; iptables -S COWRIE-INPUT; ip6tables -S DOCKER-USER 2>/dev/null || true
