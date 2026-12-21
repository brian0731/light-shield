#!/usr/bin/env bash
# === aaPanel 計畫任務（Cron）每日自動產出雙報告腳本 ===
# 在 aaPanel -> 計畫任務 -> Shell 腳本 -> 設定「每天 23:55」執行此腳本
# 執行前請修改下方 CRON_SECRET 與你的 .env 一致

set -euo pipefail

SHIELD_URL="${SHIELD_URL:-http://127.0.0.1:3030}"
CRON_SECRET="${CRON_SECRET:-change-me-to-a-long-random-secret}"

echo "[Light Shield] 開始產出今日防護報告與光之協定報告..."
curl -fsS -X POST "${SHIELD_URL}/api/reports/generate" \
  -H "Content-Type: application/json" \
  -H "x-cron-secret: ${CRON_SECRET}" \
  -d '{}' > /tmp/light-shield-daily-report.json

echo "[Light Shield] 今日雙報告產出完成！詳見專案 data/reports/ 目錄。"
