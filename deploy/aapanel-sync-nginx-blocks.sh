#!/usr/bin/env bash
# Light Shield · aaPanel Nginx 全站封鎖清單安全同步腳本
#
# 功能：
# 1. 呼叫本機 Light Shield (/api/blocks/sync-nginx) 自動清理已到期暫封並重整 data/nginx-blocklist.conf
#    （已嚴格排除 ADMIN_ALLOWLIST_IPS 管理員白名單與 [TEST] 模擬演練 IP）
# 2. 比對清單雜湊值：只有在封鎖名單實際變更時才重載 Nginx（零多餘 reload）
# 3. 重載前先執行 `nginx -t` 驗證語法；若異常則自動回滾至上一份可用備份，絕不弄壞 Nginx
#
# 前置條件（在 aaPanel Nginx 主設定 http { ... } 內加入一行）：
#   include /www/wwwroot/node/light-shield/data/nginx-blocklist.conf;
#
# aaPanel Cron 建議設定（每 1～5 分鐘執行，或緊接在 aapanel-log-collector.mjs 之後）：
#   bash /www/wwwroot/node/light-shield/deploy/aapanel-sync-nginx-blocks.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SHIELD_URL="${SHIELD_URL:-http://127.0.0.1:3030}"
SHIELD_URL="${SHIELD_URL%/}"
BLOCKLIST_FILE="${BLOCKLIST_FILE:-${ROOT_DIR}/data/nginx-blocklist.conf}"
HASH_FILE="${ROOT_DIR}/data/.nginx-blocklist.sha256"
BACKUP_FILE="${ROOT_DIR}/data/.nginx-blocklist.last-good.conf"
FORCE_RELOAD="${1:-}"

mkdir -p "$(dirname "${BLOCKLIST_FILE}")"

# 1. 請 Light Shield 先清理過期暫封並更新 nginx-blocklist.conf
if command -v curl >/dev/null 2>&1; then
  if ! curl -fsS --max-time 10 -X POST "${SHIELD_URL}/api/blocks/sync-nginx" >/dev/null; then
    echo "[Light Shield Nginx Sync] 警告：無法連線 ${SHIELD_URL}/api/blocks/sync-nginx，改檢查現有檔案。" >&2
  fi
fi

# 若清單檔尚未建立，先寫入合法空註解檔，確保 Nginx include 永遠通過語法檢查
if [ ! -f "${BLOCKLIST_FILE}" ]; then
  printf '# Light Shield Nginx blocklist (initialized empty)\n' > "${BLOCKLIST_FILE}"
fi

# 2. 計算目前清單 SHA-256（無變動則不 reload）
if command -v sha256sum >/dev/null 2>&1; then
  NEW_HASH="$(sha256sum "${BLOCKLIST_FILE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  NEW_HASH="$(shasum -a 256 "${BLOCKLIST_FILE}" | awk '{print $1}')"
else
  NEW_HASH="$(cksum "${BLOCKLIST_FILE}" | awk '{print $1}')"
fi

OLD_HASH=""
if [ -f "${HASH_FILE}" ]; then
  OLD_HASH="$(cat "${HASH_FILE}" 2>/dev/null || true)"
fi

if [ "${FORCE_RELOAD}" != "--force" ] && [ -n "${OLD_HASH}" ] && [ "${NEW_HASH}" = "${OLD_HASH}" ]; then
  echo "[Light Shield Nginx Sync] 封鎖清單無變更，略過 Nginx reload。"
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

# 4. 先執行 nginx -t 驗證，通過才 reload；失敗則自動回滾
if "${NGINX_BIN}" -t >/dev/null 2>&1; then
  cp "${BLOCKLIST_FILE}" "${BACKUP_FILE}"
  "${NGINX_BIN}" -s reload
  printf '%s\n' "${NEW_HASH}" > "${HASH_FILE}"
  DENY_COUNT="$(grep -c '^deny ' "${BLOCKLIST_FILE}" || true)"
  echo "[Light Shield Nginx Sync] 已完成全站 Nginx 重載，目前生效封鎖 IP 數：${DENY_COUNT}"
else
  echo "[Light Shield Nginx Sync] ERROR：nginx -t 檢查失敗，正在自動回滾封鎖清單！" >&2
  if [ -f "${BACKUP_FILE}" ]; then
    cp "${BACKUP_FILE}" "${BLOCKLIST_FILE}"
  else
    printf '# Light Shield Nginx blocklist (rolled back to empty after nginx -t failure)\n' > "${BLOCKLIST_FILE}"
  fi
  "${NGINX_BIN}" -t || true
  exit 1
fi
