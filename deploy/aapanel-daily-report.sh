#!/usr/bin/env bash
# === aaPanel 計畫任務（Cron）每日 00:01 自動產出含日期雙報告腳本 ===
# 在 aaPanel -> Cron（計畫任務）-> Add Task -> Shell Script：
#   執行週期：Every Day（每天） 00 時 01 分
#   腳本內容：
#     bash /www/wwwroot/node/light-shield/deploy/aapanel-daily-report.sh
#
# 產出檔案（自動帶日期 YYYY-MM-DD）：
#   data/reports/defense-YYYY-MM-DD.md
#   data/reports/light-protocol-YYYY-MM-DD.md
#   data/reports/summary-YYYY-MM-DD.json
#
# 若希望在 00:01 產出「昨天日期」的結算報告，可在呼叫前加：
#   export REPORT_DATE="$(date -d yesterday +%F)"

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"

# 若未手動 export CRON_SECRET，自動從專案 .env 讀取（避免 401）
if [ -z "${CRON_SECRET:-}" ] && [ -f "${ENV_FILE}" ]; then
  CRON_SECRET="$(grep -E '^CRON_SECRET=' "${ENV_FILE}" | tail -n 1 | cut -d '=' -f 2- | tr -d '\r"' | xargs || true)"
fi

SHIELD_URL="${SHIELD_URL:-http://127.0.0.1:3030}"
SHIELD_URL="${SHIELD_URL%/}"
CRON_SECRET="${CRON_SECRET:-change-me-to-a-long-random-secret}"
REPORT_DATE="${REPORT_DATE:-$(date +%F)}"

echo "[Light Shield] 開始產出 ${REPORT_DATE} 每日雙報告..."
curl -fsS -X POST "${SHIELD_URL}/api/reports/generate" \
  -H "Content-Type: application/json" \
  -H "x-cron-secret: ${CRON_SECRET}" \
  -d "{\"date\":\"${REPORT_DATE}\"}" > /tmp/light-shield-daily-report.json

echo "[Light Shield] 產出完成！"
echo "  - ${ROOT_DIR}/data/reports/defense-${REPORT_DATE}.md"
echo "  - ${ROOT_DIR}/data/reports/light-protocol-${REPORT_DATE}.md"
