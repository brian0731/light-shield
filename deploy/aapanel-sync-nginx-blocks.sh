#!/usr/bin/env bash
# Light Shield · aaPanel Nginx 全站封鎖清單 + Phase 1 虛擬補丁護盾安全同步腳本
#
# 功能：
# 1. 呼叫本機 Light Shield (/api/blocks/sync-nginx 與 /api/patches/sync-nginx)
#    更新 data/nginx-blocklist.conf（IP 封鎖）與 data/nginx-virtual-patches.conf（入口虛擬補丁）
# 2. 合併計算兩個檔案雜湊值：只有在內容實際變動時才重載 Nginx（零多餘 reload）
# 3. 重載前強制執行 `nginx -t` 驗證語法；若異常則自動回滾至上一份可用備份，絕不弄壞 Nginx
#
# Nginx 掛載方式：
#   - http { ... } 區塊（全站 IP 封鎖）：
#       include /www/wwwroot/node/light-shield/data/nginx-blocklist.conf;
#   - 目標網站 server { ... } 區塊或 aaPanel extension/ 獨立檔（Phase 1 第 1 毫秒虛擬補丁）：
#       include /www/wwwroot/node/light-shield/data/nginx-virtual-patches.conf;

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SHIELD_URL="${SHIELD_URL:-http://127.0.0.1:3030}"
SHIELD_URL="${SHIELD_URL%/}"
BLOCKLIST_FILE="${BLOCKLIST_FILE:-${ROOT_DIR}/data/nginx-blocklist.conf}"
VPATCH_FILE="${VPATCH_FILE:-${ROOT_DIR}/data/nginx-virtual-patches.conf}"
VPATCH_NODE_FILE="${VPATCH_NODE_FILE:-${ROOT_DIR}/data/nginx-virtual-patches-nodejs.conf}"
VPATCH_PHP_FILE="${VPATCH_PHP_FILE:-${ROOT_DIR}/data/nginx-virtual-patches-php.conf}"
HASH_FILE="${ROOT_DIR}/data/.nginx-sync.sha256"
BLOCK_BACKUP="${ROOT_DIR}/data/.nginx-blocklist.last-good.conf"
VPATCH_BACKUP="${ROOT_DIR}/data/.nginx-virtual-patches.last-good.conf"
VPATCH_NODE_BACKUP="${ROOT_DIR}/data/.nginx-virtual-patches-nodejs.last-good.conf"
VPATCH_PHP_BACKUP="${ROOT_DIR}/data/.nginx-virtual-patches-php.last-good.conf"
FORCE_RELOAD="${1:-}"

mkdir -p "$(dirname "${BLOCKLIST_FILE}")"

# 1. 請 Light Shield 同步 IP 封鎖清單與已核准的虛擬補丁檔
if command -v curl >/dev/null 2>&1; then
  curl -fsS --max-time 10 -X POST "${SHIELD_URL}/api/blocks/sync-nginx" >/dev/null 2>&1 || \
    echo "[Light Shield Nginx Sync] 警告：無法連線 /api/blocks/sync-nginx，改檢查現有檔案。" >&2
  curl -fsS --max-time 10 -X POST "${SHIELD_URL}/api/patches/sync-nginx" >/dev/null 2>&1 || true
fi

if [ ! -f "${BLOCKLIST_FILE}" ]; then
  printf '# Light Shield Nginx blocklist (initialized empty)\n' > "${BLOCKLIST_FILE}"
fi
if [ ! -f "${VPATCH_FILE}" ]; then
  printf '# Light Shield Phase 1 virtual patches (initialized empty)\n' > "${VPATCH_FILE}"
fi
if [ ! -f "${VPATCH_NODE_FILE}" ]; then
  printf '# Light Shield Phase 1 virtual patches NODEJS (initialized empty)\n' > "${VPATCH_NODE_FILE}"
fi
if [ ! -f "${VPATCH_PHP_FILE}" ]; then
  printf '# Light Shield Phase 1 virtual patches PHP (initialized empty)\n' > "${VPATCH_PHP_FILE}"
fi

# 2. 合併雜湊檢查
if command -v sha256sum >/dev/null 2>&1; then
  NEW_HASH="$(cat "${BLOCKLIST_FILE}" "${VPATCH_FILE}" "${VPATCH_NODE_FILE}" "${VPATCH_PHP_FILE}" | sha256sum | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  NEW_HASH="$(cat "${BLOCKLIST_FILE}" "${VPATCH_FILE}" "${VPATCH_NODE_FILE}" "${VPATCH_PHP_FILE}" | shasum -a 256 | awk '{print $1}')"
else
  NEW_HASH="$(cat "${BLOCKLIST_FILE}" "${VPATCH_FILE}" "${VPATCH_NODE_FILE}" "${VPATCH_PHP_FILE}" | cksum | awk '{print $1}')"
fi

OLD_HASH=""
if [ -f "${HASH_FILE}" ]; then
  OLD_HASH="$(cat "${HASH_FILE}" 2>/dev/null || true)"
fi

if [ "${FORCE_RELOAD}" != "--force" ] && [ -n "${OLD_HASH}" ] && [ "${NEW_HASH}" = "${OLD_HASH}" ]; then
  echo "[Light Shield Nginx Sync] IP 封鎖與虛擬補丁清單無變更，略過 Nginx reload。"
  exit 0
fi

# 3. 偵測 aaPanel / 系統 Nginx 執行檔
NGINX_BIN="${NGINX_BIN:-}"
if [ -z "${NGINX_BIN}" ]; then
  if [ -x /www/server/nginx/sbin/nginx ]; then
    NGINX_BIN="/www/server/nginx/sbin/nginx"
  else
    NGINX_BIN="$(command -v nginx || true)"
  fi
fi

if [ -z "${NGINX_BIN}" ] || [ ! -x "${NGINX_BIN}" ]; then
  echo "[Light Shield Nginx Sync] 找不到 nginx 執行檔，請設定 NGINX_BIN 環境變數。" >&2
  exit 1
fi

# 4. 先執行 nginx -t 驗證，通過才 reload；失敗則全部設定檔自動回滾
if "${NGINX_BIN}" -t >/dev/null 2>&1; then
  cp "${BLOCKLIST_FILE}" "${BLOCK_BACKUP}"
  cp "${VPATCH_FILE}" "${VPATCH_BACKUP}"
  cp "${VPATCH_NODE_FILE}" "${VPATCH_NODE_BACKUP}"
  cp "${VPATCH_PHP_FILE}" "${VPATCH_PHP_BACKUP}"
  "${NGINX_BIN}" -s reload
  printf '%s\n' "${NEW_HASH}" > "${HASH_FILE}"
  DENY_COUNT="$(grep -c '^deny ' "${BLOCKLIST_FILE}" || true)"
  VPATCH_NODE_COUNT="$(grep -c '^if (' "${VPATCH_NODE_FILE}" || true)"
  VPATCH_PHP_COUNT="$(grep -c '^if (' "${VPATCH_PHP_FILE}" || true)"
  echo "[Light Shield Nginx Sync] Nginx 重載完成：IP 封鎖 ${DENY_COUNT} 筆 · 虛擬補丁 Node=${VPATCH_NODE_COUNT} 條 / PHP=${VPATCH_PHP_COUNT} 條。"
else
  echo "[Light Shield Nginx Sync] ERROR：nginx -t 檢查失敗，正在自動回滾！" >&2
  if [ -f "${BLOCK_BACKUP}" ]; then
    cp "${BLOCK_BACKUP}" "${BLOCKLIST_FILE}"
  else
    printf '# Light Shield blocklist rolled back\n' > "${BLOCKLIST_FILE}"
  fi
  if [ -f "${VPATCH_BACKUP}" ]; then
    cp "${VPATCH_BACKUP}" "${VPATCH_FILE}"
  else
    printf '# Light Shield virtual patches rolled back\n' > "${VPATCH_FILE}"
  fi
  if [ -f "${VPATCH_NODE_BACKUP}" ]; then
    cp "${VPATCH_NODE_BACKUP}" "${VPATCH_NODE_FILE}"
  else
    printf '# Light Shield virtual patches NODEJS rolled back\n' > "${VPATCH_NODE_FILE}"
  fi
  if [ -f "${VPATCH_PHP_BACKUP}" ]; then
    cp "${VPATCH_PHP_BACKUP}" "${VPATCH_PHP_FILE}"
  else
    printf '# Light Shield virtual patches PHP rolled back\n' > "${VPATCH_PHP_FILE}"
  fi
  "${NGINX_BIN}" -t || true
  exit 1
fi
