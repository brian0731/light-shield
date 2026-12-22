#!/usr/bin/env bash
# Light Shield Phase 1 · aaPanel 全站自動分流掛載 AI 虛擬補丁腳本（防 rebuild 重寫 + 一鍵回滾）
#
# 功能：
# 1. 自動掃描 /www/server/panel/vhost/nginx/*.conf 內所有「啟用中（未註解）」的 extension/ 目錄
# 2. 自動分流：
#    - Node.js 專案（node_*.conf）  -> 掛載 data/nginx-virtual-patches-nodejs.conf
#    - PHP / 一般網站（其他 .conf） -> 掛載 data/nginx-virtual-patches-php.conf（自動避開 .php? 與 Node 規則）
# 3. 內建防自鎖保護：自動略過 lightshield 本體，以及已被註解（停用中）的網站
# 4. 重載前必跑 nginx -t，若語法檢查失敗會自動回滾所有新掛載檔
#
# 用法：
#   bash /www/wwwroot/node/light-shield/deploy/aapanel-attach-virtual-patches.sh --dry-run   # 先預覽清單（不修改）
#   bash /www/wwwroot/node/light-shield/deploy/aapanel-attach-virtual-patches.sh --apply     # 正式批次掛載並重載 Nginx
#   bash /www/wwwroot/node/light-shield/deploy/aapanel-attach-virtual-patches.sh --detach    # 一鍵撤除全部站點虛擬補丁

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VHOST_DIR="${VHOST_DIR:-/www/server/panel/vhost/nginx}"
EXT_BASE="${EXT_BASE:-/www/server/panel/vhost/nginx/extension}"
EXT_FILENAME="light-shield-vpatch.conf"
SHIELD_URL="${SHIELD_URL:-http://127.0.0.1:3030}"
VPATCH_NODE_FILE="${ROOT_DIR}/data/nginx-virtual-patches-nodejs.conf"
VPATCH_PHP_FILE="${ROOT_DIR}/data/nginx-virtual-patches-php.conf"
SKIP_SITES="${SKIP_SITES:-lightshield}"
MODE="${1:---dry-run}"

NGINX_BIN="${NGINX_BIN:-}"
if [ -z "${NGINX_BIN}" ]; then
  if [ -x /www/server/nginx/sbin/nginx ]; then
    NGINX_BIN="/www/server/nginx/sbin/nginx"
  else
    NGINX_BIN="$(command -v nginx || true)"
  fi
fi

if [ "${MODE}" = "--detach" ]; then
  echo "[Light Shield Attach] 正在撤除所有站點的 ${EXT_FILENAME}..."
  REMOVED=0
  while IFS= read -r -d '' f; do
    rm -f "$f"
    echo "  - 已移除：$f"
    REMOVED=$((REMOVED + 1))
  done < <(find "${EXT_BASE}" -maxdepth 2 -type f -name "${EXT_FILENAME}" -print0 2>/dev/null || true)

  if [ -n "${NGINX_BIN}" ] && [ -x "${NGINX_BIN}" ]; then
    "${NGINX_BIN}" -t && "${NGINX_BIN}" -s reload
    echo "[Light Shield Attach] 已撤除 ${REMOVED} 個站點並完成 Nginx 重載。"
  else
    echo "[Light Shield Attach] 已移除 ${REMOVED} 個檔案（未偵測到 nginx 執行檔）。"
  fi
  exit 0
fi

# 確保先向本機 Light Shield 同步產生最新分流檔
if [ "${MODE}" = "--apply" ]; then
  mkdir -p "${ROOT_DIR}/data"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 10 -X POST "${SHIELD_URL%/}/api/patches/sync-nginx" >/dev/null 2>&1 || true
  fi
  [ -f "${VPATCH_NODE_FILE}" ] || printf '# Light Shield Phase 1 virtual patches NODEJS (initialized empty)\n' > "${VPATCH_NODE_FILE}"
  [ -f "${VPATCH_PHP_FILE}" ] || printf '# Light Shield Phase 1 virtual patches PHP (initialized empty)\n' > "${VPATCH_PHP_FILE}"
fi

is_skipped() {
  local name="$1"
  local IFS=','
  for item in ${SKIP_SITES}; do
    if [ "${name}" = "${item}" ]; then
      return 0
    fi
  done
  return 1
}

NODE_LIST=()
PHP_LIST=()
SKIP_LIST=()
CREATED_FILES=()

for conf in "${VHOST_DIR}"/*.conf; do
  [ -f "${conf}" ] || continue
  base="$(basename "${conf}")"

  # 僅抓取「未註解」的 extension include 行
  ext_line="$(grep -E '^[[:space:]]*include[[:space:]]+/www/server/panel/vhost/nginx/extension/[^/]+/\*\.conf;' "${conf}" | head -n 1 || true)"
  if [ -z "${ext_line}" ]; then
    continue
  fi

  ext_name="$(printf '%s\n' "${ext_line}" | sed -E 's|.*/extension/([^/]+)/\*\.conf;.*|\1|')"
  if [ -z "${ext_name}" ]; then
    continue
  fi

  if is_skipped "${ext_name}"; then
    SKIP_LIST+=("${ext_name} (${base})")
    continue
  fi

  if [[ "${base}" == node_* ]]; then
    NODE_LIST+=("${ext_name}")
    target_include="include ${VPATCH_NODE_FILE};"
  else
    PHP_LIST+=("${ext_name}")
    target_include="include ${VPATCH_PHP_FILE};"
  fi

  if [ "${MODE}" = "--apply" ]; then
    mkdir -p "${EXT_BASE}/${ext_name}"
    dest="${EXT_BASE}/${ext_name}/${EXT_FILENAME}"
    [ -f "${dest}" ] || CREATED_FILES+=("${dest}")
    printf '# Light Shield Phase 1 auto-attached (safe across aaPanel rebuilds)\n%s\n' "${target_include}" > "${dest}"
  fi
done

echo "=== Light Shield 全站 AI 虛擬補丁分流掛載報告 (${MODE}) ==="
echo "▸ Node.js 站點（掛載 nginx-virtual-patches-nodejs.conf）：${#NODE_LIST[@]} 個"
for s in "${NODE_LIST[@]}"; do echo "    [NODE] ${s}"; done
echo "▸ PHP / 一般站點（掛載 nginx-virtual-patches-php.conf）：${#PHP_LIST[@]} 個"
for s in "${PHP_LIST[@]}"; do echo "    [PHP ] ${s}"; done
echo "▸ 安全略過（控制面板防自鎖）：${#SKIP_LIST[@]} 個"
for s in "${SKIP_LIST[@]}"; do echo "    [SKIP] ${s}"; done

if [ "${MODE}" != "--apply" ]; then
  echo ""
  echo "（目前為 --dry-run 預覽模式，未修改任何檔案。確認無誤請執行 --apply）"
  exit 0
fi

if [ -z "${NGINX_BIN}" ] || [ ! -x "${NGINX_BIN}" ]; then
  echo "[Light Shield Attach] ERROR：找不到 nginx 執行檔，請設定 NGINX_BIN。" >&2
  exit 1
fi

if "${NGINX_BIN}" -t; then
  "${NGINX_BIN}" -s reload
  echo ""
  echo "✅ 全部 ${#NODE_LIST[@]} 個 Node.js 站點 + ${#PHP_LIST[@]} 個 PHP/一般站點已成功掛載並完成 Nginx 重載！"
  echo "   （寫在 aaPanel extension/ 目錄內，rebuild 主設定檔也不會遺失；隨時可用 --detach 一鍵撤除）"
else
  echo "❌ nginx -t 檢查失敗，正在自動回滾本次新建立的檔案..." >&2
  for f in "${CREATED_FILES[@]}"; do
    rm -f "$f"
  done
  "${NGINX_BIN}" -t || true
  exit 1
fi
