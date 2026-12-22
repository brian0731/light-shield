#!/usr/bin/env bash
# Light Shield · 一鍵安裝 Cloudflare + 騰訊雲 EdgeOne 完整 Real-IP 還原設定至 aaPanel Nginx
# 用法：
#   cd /www/wwwroot/node/light-shield
#   git pull origin main
#   bash deploy/aapanel-install-cdn-realip.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NGINX_CONF_DIR="${NGINX_CONF_DIR:-/www/server/nginx/conf}"
EDGEONE_SRC="${SCRIPT_DIR}/nginx-edgeone-realip.conf"
CDN_DST="${NGINX_CONF_DIR}/cdn-realip.conf"
MAIN_DST="${NGINX_CONF_DIR}/cloudflare-realip.conf"

if [ ! -f "${EDGEONE_SRC}" ]; then
  echo "[ERROR] 找不到 ${EDGEONE_SRC}" >&2
  exit 1
fi

NGINX_BIN="${NGINX_BIN:-}"
if [ -z "${NGINX_BIN}" ]; then
  if [ -x /www/server/nginx/sbin/nginx ]; then
    NGINX_BIN="/www/server/nginx/sbin/nginx"
  else
    NGINX_BIN="$(command -v nginx || true)"
  fi
fi

if [ -z "${NGINX_BIN}" ] || [ ! -x "${NGINX_BIN}" ]; then
  echo "[ERROR] 找不到 nginx 執行檔，請設定 NGINX_BIN。" >&2
  exit 1
fi

mkdir -p "${NGINX_CONF_DIR}"

# Backup existing configs for instant rollback if nginx -t ever fails
[ -f "${CDN_DST}" ] && cp "${CDN_DST}" "${CDN_DST}.bak"
[ -f "${MAIN_DST}" ] && cp "${MAIN_DST}" "${MAIN_DST}.bak"

cp "${EDGEONE_SRC}" "${CDN_DST}"

cat > "${MAIN_DST}" << 'EOF'
# Light Shield · Unified Real-IP Restore (Cloudflare + Tencent Cloud EdgeOne)
real_ip_header X-Forwarded-For;
real_ip_recursive on;
include /www/server/nginx/conf/cdn-realip.conf;

# Cloudflare official IPv4
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 103.21.244.0/22;
set_real_ip_from 103.22.200.0/22;
set_real_ip_from 103.31.4.0/22;
set_real_ip_from 141.101.64.0/18;
set_real_ip_from 108.162.192.0/18;
set_real_ip_from 190.93.240.0/20;
set_real_ip_from 188.114.96.0/20;
set_real_ip_from 197.234.240.0/22;
set_real_ip_from 198.41.128.0/17;
set_real_ip_from 162.158.0.0/15;
set_real_ip_from 104.16.0.0/13;
set_real_ip_from 104.24.0.0/14;
set_real_ip_from 172.64.0.0/13;
set_real_ip_from 131.0.72.0/22;

# Cloudflare official IPv6
set_real_ip_from 2400:cb00::/32;
set_real_ip_from 2606:4700::/32;
set_real_ip_from 2803:f800::/32;
set_real_ip_from 2405:b500::/32;
set_real_ip_from 2405:8100::/32;
set_real_ip_from 2a06:98c0::/29;
set_real_ip_from 2c0f:f248::/32;
EOF

if "${NGINX_BIN}" -t; then
  "${NGINX_BIN}" -s reload
  COUNT="$(grep -c '^set_real_ip_from ' "${CDN_DST}" || true)"
  echo "[OK] 已安裝並重載 Nginx：騰訊雲 EdgeOne (${COUNT} 條 IPv4/IPv6 網段) + Cloudflare (22 條網段)。"
else
  echo "[ERROR] nginx -t 失敗，正在回滾舊設定..." >&2
  [ -f "${CDN_DST}.bak" ] && mv "${CDN_DST}.bak" "${CDN_DST}"
  [ -f "${MAIN_DST}.bak" ] && mv "${MAIN_DST}.bak" "${MAIN_DST}"
  exit 1
fi
