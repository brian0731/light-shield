#!/usr/bin/env bash
# === Light Shield Phase 4 · 主機軟體指紋健檢回報腳本（aaPanel 每日 Cron）===
# 在 aaPanel -> Cron（計畫任務）-> Add Task -> Shell Script：
#   執行週期：Every Day（每天） 03 時 45 分（在 03:30 CVE 同步之後）
#   腳本內容：
#     bash /www/wwwroot/node/light-shield/deploy/aapanel-host-fingerprint.sh
#
# 功能：
#   安全唯讀採集本機實際運行的 Node.js、所有 aaPanel PHP 版本、MySQL、Nginx 版本號，
#   回報至 POST /api/intel/host-stack，讓漏洞情報庫 3 秒高亮標出真正影響本機的 CVE！

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"

if [ -z "${CRON_SECRET:-}" ] && [ -f "${ENV_FILE}" ]; then
  CRON_SECRET="$(grep -E '^CRON_SECRET=' "${ENV_FILE}" | tail -n 1 | cut -d '=' -f 2- | tr -d '\r"' | xargs || true)"
fi

SHIELD_URL="${SHIELD_URL:-http://127.0.0.1:3030}"
SHIELD_URL="${SHIELD_URL%/}"
CRON_SECRET="${CRON_SECRET:-change-me-to-a-long-random-secret}"

extract_ver() {
  echo "$1" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1 || true
}

NODE_VER="$(extract_ver "$(node -v 2>/dev/null || true)")"

PHP_VERSIONS_CSV=""
if command -v php >/dev/null 2>&1; then
  V="$(extract_ver "$(php -v 2>/dev/null | head -n 1 || true)")"
  [ -n "$V" ] && PHP_VERSIONS_CSV="$V"
fi
if [ -d "/www/server/php" ]; then
  for bin in /www/server/php/*/bin/php; do
    if [ -x "$bin" ]; then
      V="$(extract_ver "$("$bin" -v 2>/dev/null | head -n 1 || true)")"
      if [ -n "$V" ]; then
        if [ -z "$PHP_VERSIONS_CSV" ]; then
          PHP_VERSIONS_CSV="$V"
        else
          PHP_VERSIONS_CSV="${PHP_VERSIONS_CSV},${V}"
        fi
      fi
    fi
  done
fi

MYSQL_BIN="mysql"
[ -x "/www/server/mysql/bin/mysql" ] && MYSQL_BIN="/www/server/mysql/bin/mysql"
MYSQL_VER="$(extract_ver "$("$MYSQL_BIN" --version 2>/dev/null || true)")"

NGINX_BIN="nginx"
[ -x "/www/server/nginx/sbin/nginx" ] && NGINX_BIN="/www/server/nginx/sbin/nginx"
NGINX_VER="$(extract_ver "$("$NGINX_BIN" -v 2>&1 || true)")"

HOSTNAME_VAL="$(hostname 2>/dev/null || echo 'aapanel-host')"
OS_REL="$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d '=' -f 2- | tr -d '"' || uname -sr)"

PAYLOAD="$(cat <<EOF
{
  "hostname": "${HOSTNAME_VAL}",
  "osRelease": "${OS_REL}",
  "nodeVersion": "${NODE_VER}",
  "phpVersions": "${PHP_VERSIONS_CSV}",
  "mysqlVersion": "${MYSQL_VER}",
  "nginxVersion": "${NGINX_VER}",
  "source": "aapanel-cron-fingerprint"
}
EOF
)"

echo "[Light Shield Phase 4] 回報主機指紋：Node=${NODE_VER:-無} PHP=[${PHP_VERSIONS_CSV:-無}] MySQL=${MYSQL_VER:-無} Nginx=${NGINX_VER:-無}"
RESP="$(curl -fsS --max-time 30 -X POST "${SHIELD_URL}/api/intel/host-stack" \
  -H "Content-Type: application/json" \
  -H "x-cron-secret: ${CRON_SECRET}" \
  -d "${PAYLOAD}")"

echo "[Light Shield Phase 4] 完成：${RESP}"
