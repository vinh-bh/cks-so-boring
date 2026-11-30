#!/usr/bin/env bash
# Tải DB-IP Lite (City + ASN, CC BY 4.0, không cần tài khoản) vào /opt/dashboard/geoip. Idempotent.
# Bản mới ra đầu mỗi tháng; chạy lại hàng tháng (deploy-dashboard.sh cài timer).
set -euo pipefail
DST=/opt/dashboard/geoip; install -d -m 0755 "$DST"
for kind in city asn; do
  out="$DST/dbip-$kind-lite.mmdb"
  for m in "$(date -u +%Y-%m)" "$(date -u -d '-1 month' +%Y-%m)"; do   # đầu tháng bản mới có thể chưa ra
    url="https://download.db-ip.com/free/dbip-$kind-lite-$m.mmdb.gz"
    if curl -sfL --max-time 300 -o "$out.gz.tmp" "$url"; then
      gunzip -c "$out.gz.tmp" > "$out.tmp" && rm -f "$out.gz.tmp"
      # Kiểm tra là file MaxMind DB hợp lệ (có marker metadata) trước khi thay
      grep -aq $'\xab\xcd\xefMaxMind.com' "$out.tmp" || { echo "file lỗi: $url" >&2; rm -f "$out.tmp"; exit 1; }
      chmod 0644 "$out.tmp"; mv "$out.tmp" "$out"; echo "ok $kind $m $(du -h "$out" | cut -f1)"; break
    fi
  done
done
