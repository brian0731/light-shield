#!/usr/bin/env bash
# === Light Shield · aaPanel Node.js Project 一鍵自動排查腳本 ===
# 用法（在 aaPanel 終端機進入專案目錄後執行）：
#   cd /www/wwwroot/light-shield
#   bash deploy/aapanel-diagnose.sh

set -u

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$APP_DIR"

PASS=0
WARN=0
FAIL=0

ok()   { echo "  [PASS] $1"; PASS=$((PASS+1)); }
warn() { echo "  [WARN] $1"; WARN=$((WARN+1)); }
fail() { echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }

echo "============================================================"
echo "  Light Shield · aaPanel Node.js Project 自動排查工具"
echo "  專案目錄: $APP_DIR"
echo "============================================================"

# 1. Node.js 版本檢查
echo "[1/8] 檢查 Node.js 版本..."
if command -v node >/dev/null 2>&1; then
  NODE_VER="$(node -v)"
  NODE_MAJOR="$(echo "$NODE_VER" | sed -E 's/^v([0-9]+).*/\1/')"
  if [ "$NODE_MAJOR" -ge 22 ]; then
    ok "Node.js 版本 $NODE_VER（建議 22.22.3+ 或 24.15.0+）"
  else
    fail "Node.js 版本過舊（目前 $NODE_VER），Nuxt 4.7.1 需要 Node 22+。請在 aaPanel Node Version Manager 切換版本。"
  fi
else
  fail "找不到 node 指令。請在 aaPanel -> Website -> Node Project -> Node Version Manager 安裝 Node 22+。"
fi

# 2. .env 設定檢查（自動遮蔽密鑰）
echo "[2/8] 檢查 .env 環境變數..."
PORT_VAL="3030"
if [ -f ".env" ]; then
  ok "已找到 .env 檔案"
  DIFY_URL_VAL="$(grep -E '^DIFY_API_URL=' .env | head -n1 | cut -d'=' -f2- | tr -d '\r\"'\''')"
  DIFY_KEY_VAL="$(grep -E '^DIFY_API_KEY=' .env | head -n1 | cut -d'=' -f2- | tr -d '\r\"'\''')"
  DIFY_MODE_VAL="$(grep -E '^DIFY_MODE=' .env | head -n1 | cut -d'=' -f2- | tr -d '\r\"'\''')"
  PORT_TMP="$(grep -E '^PORT=' .env | head -n1 | cut -d'=' -f2- | tr -d '\r\"'\''')"
  CRON_VAL="$(grep -E '^CRON_SECRET=' .env | head -n1 | cut -d'=' -f2- | tr -d '\r\"'\''')"
  [ -n "$PORT_TMP" ] && PORT_VAL="$PORT_TMP"

  if [ -n "$DIFY_URL_VAL" ] && [ -n "$DIFY_KEY_VAL" ]; then
    ok "DIFY_API_URL 與 DIFY_API_KEY 已填寫（DIFY_MODE=${DIFY_MODE_VAL:-workflow}）"
  else
    warn "DIFY_API_URL 或 DIFY_API_KEY 未填寫（系統會以本機規則降級模式運行）"
  fi

  if [ "$CRON_VAL" = "change-me-to-a-long-random-secret" ] || [ -z "$CRON_VAL" ]; then
    warn "CRON_SECRET 仍為預設值或空值，建議改成隨機長字串"
  else
    ok "CRON_SECRET 已自訂"
  fi
else
  fail "缺少 .env 檔案！請執行：cp .env.example .env 並填入 DIFY 與白名單設定。"
fi

# 3. 正式建置產物檢查
echo "[3/8] 檢查 Nuxt 正式版建置產物 (.output/server/index.mjs)..."
if [ -f ".output/server/index.mjs" ]; then
  ok "已找到 .output/server/index.mjs"
else
  fail "尚未建置！請執行：npm install && npm run build"
fi

# 4. data 目錄與 www 權限檢查
echo "[4/8] 檢查 data/ 與 reports/ 寫入權限..."
mkdir -p "$APP_DIR/data/reports" 2>/dev/null || true
if [ -w "$APP_DIR/data" ] && [ -w "$APP_DIR/data/reports" ]; then
  OWNER="$(stat -c '%U:%G' "$APP_DIR/data" 2>/dev/null || echo 'unknown')"
  ok "data/ 目錄可寫入（目前擁有者：$OWNER；若 aaPanel 以 www 啟動請確保 chown -R www:www $APP_DIR/data）"
else
  fail "data/ 無法寫入！請執行：chown -R www:www $APP_DIR/data && chmod -R 755 $APP_DIR/data"
fi

# 5. 本機監聽埠號檢查
echo "[5/8] 檢查連接埠 127.0.0.1:${PORT_VAL} 是否監聽中..."
if command -v ss >/dev/null 2>&1 && ss -tln | grep -q ":${PORT_VAL} "; then
  ok "連接埠 ${PORT_VAL} 正在監聽"
elif command -v netstat >/dev/null 2>&1 && netstat -tln | grep -q ":${PORT_VAL} "; then
  ok "連接埠 ${PORT_VAL} 正在監聽"
else
  fail "連接埠 ${PORT_VAL} 未監聽！請到 aaPanel -> Website -> Node Project 查看專案狀態與啟動日誌（Log）。"
fi

# 6. 本機 API 健康檢查
echo "[6/8] 測試本機 API (/api/overview)..."
if command -v curl >/dev/null 2>&1; then
  HTTP_CODE="$(curl -s -o /tmp/light-shield-health.json -w "%{http_code}" "http://127.0.0.1:${PORT_VAL}/api/overview" || echo "000")"
  if [ "$HTTP_CODE" = "200" ]; then
    ok "本機 API 回應 200 OK"
  else
    fail "本機 API 回應異常（HTTP $HTTP_CODE）。請檢查 Node Project 日誌是否有啟動錯誤。"
  fi
else
  warn "系統未安裝 curl，跳過本機 HTTP 探測"
fi

# 7. 本機單元測試與 Dify 實測
echo "[7/8] 執行核心單元測試與 Dify 連線測試..."
if npm test >/dev/null 2>&1; then
  ok "核心單元測試 (npm test) 全部通過"
else
  fail "npm test 未通過，請單獨執行 npm test 查看詳細錯誤。"
fi

if [ -f "tests/test-dify-live.mjs" ] && [ -f ".env" ]; then
  if node tests/test-dify-live.mjs >/tmp/light-shield-dify-test.log 2>&1; then
    ok "Dify API 即時連線測試通過"
  else
    warn "Dify API 連線未通過（請執行 node tests/test-dify-live.mjs 查看錯誤，常見原因：DIFY_MODE 應設為 chat 或防火牆擋出站）"
  fi
fi

# 8. Nginx 設定語法檢查
echo "[8/8] 檢查 Nginx 設定語法..."
if command -v nginx >/dev/null 2>&1; then
  if nginx -t >/dev/null 2>&1; then
    ok "nginx -t 語法檢查通過"
  else
    fail "nginx -t 檢查失敗！請在 aaPanel 檢查網站 Nginx 設定檔。"
  fi
else
  warn "未偵測到 nginx 指令（若非本機反代可忽略）"
fi

echo "============================================================"
echo "  排查結果：PASS=${PASS}  |  WARN=${WARN}  |  FAIL=${FAIL}"
echo "============================================================"
if [ "$FAIL" -gt 0 ]; then
  echo "  建議：先依序修正上方 [FAIL] 項目，再重跑 bash deploy/aapanel-diagnose.sh"
  exit 1
fi
echo "  系統健康！若要測試每日雙報告，可執行：bash deploy/aapanel-daily-report.sh"
exit 0
