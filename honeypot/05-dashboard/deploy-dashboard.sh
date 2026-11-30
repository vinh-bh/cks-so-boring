#!/usr/bin/env bash
# Triển khai dashboard + Cloudflare Tunnel lên /opt/dashboard. Idempotent.
#   sudo bash deploy-dashboard.sh            # quick tunnel (*.trycloudflare.com) nếu chưa có tunnel.env
#   sudo bash deploy-dashboard.sh --named    # named tunnel: cần /opt/dashboard/tunnel.env (TUNNEL_TOKEN=...)
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"; DST=/opt/dashboard
log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Cần chạy bằng sudo"
PROFILE=quick; [[ "${1:-}" == --named || -f $DST/tunnel.env ]] && PROFILE=named
[[ $PROFILE == named && ! -f $DST/tunnel.env ]] && die "Thiếu $DST/tunnel.env (TUNNEL_TOKEN=...)"
docker volume inspect cowrie_cowrie-var >/dev/null || die "Chưa có volume cowrie_cowrie-var (deploy Cowrie trước)"

log "1. Copy mã nguồn"
install -d -m 0755 "$DST"
rsync -a --delete --exclude tunnel.env --exclude geoip "$SRC/" "$DST/src/"
[[ -f $DST/tunnel.env ]] && chmod 0600 "$DST/tunnel.env"

log "2. Egress rule (dùng chung cowrie-egress.service)"
install -m 0755 "$SRC/../02-cowrie/egress/cowrie-egress.sh" /usr/local/sbin/cowrie-egress.sh
systemctl restart cowrie-egress.service

log "3. GeoIP (DB-IP Lite) + timer cập nhật hàng tháng"
[[ -s $DST/geoip/dbip-city-lite.mmdb && -s $DST/geoip/dbip-asn-lite.mmdb ]] || bash "$SRC/fetch-geoip.sh"
install -m 0755 "$SRC/fetch-geoip.sh" /usr/local/sbin/dashboard-fetch-geoip.sh
cat > /etc/systemd/system/dashboard-geoip.service <<UNIT
[Unit]
Description=Cập nhật DB-IP Lite cho dashboard
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/dashboard-fetch-geoip.sh
ExecStartPost=/usr/bin/docker restart dashboard
UNIT
cat > /etc/systemd/system/dashboard-geoip.timer <<UNIT
[Unit]
Description=Cập nhật DB-IP Lite hàng tháng
[Timer]
OnCalendar=*-*-03 04:00:00
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload; systemctl enable --now dashboard-geoip.timer >/dev/null

log "4. Build + chạy (profile $PROFILE)"
DC=(docker compose -f "$DST/src/docker-compose.yml" --profile "$PROFILE")
"${DC[@]}" config -q
"${DC[@]}" build --pull=false
"${DC[@]}" up -d --remove-orphans
sleep 8
"${DC[@]}" ps
docker logs --tail 5 dashboard 2>&1
if [[ $PROFILE == quick ]]; then
  for i in $(seq 20); do URL=$(docker logs tunnel 2>&1 | grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' | tail -1); [[ -n "$URL" ]] && break; sleep 2; done
  echo; echo "PUBLIC URL: ${URL:-(chưa có, xem: docker logs tunnel)}"
else
  docker logs --tail 5 tunnel 2>&1
fi
