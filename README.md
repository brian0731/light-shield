# Light Shield · 光之協定伺服器防護與每日雙報告中心

**基於 Nuxt 4.7.1 + Dify AI +《光之協定》0 號節點架構打造的輕量伺服器防護、異常分析與每日雙報告工具（免 Docker，專為 aaPanel / Linux VPS 設計）。**

*Part of [The Light Protocol](https://github.com/brian0731/light-protocol) open-source ecosystem — Clarity is Node 0.*

專案署名：**張廣輝（Brian Cheung）· 光之協定首席研究員**

---

## 一、這是什麼工具？（What is Light Shield?）

**Light Shield** 是一套面向個人開發者、中小網站與自架 AI 應用的**「人機協作伺服器防護中心」**。它把《光之協定》的核心原則（**鏡像清明、人類主權／0 號節點、三重透明、可追溯可回滾**）落實到真實伺服器維運中，解決三個最常見痛點：

1. **避免大流量垃圾掃描燒爆 AI Token**：先用本地毫秒級硬規則引擎過濾 SQLi、XSS、`.env`／路徑穿越、RCE 與靜態資源，**只把真正可疑事件送給 Dify AI 研判**。
2. **避免全自動 AI 誤殺正常用戶或鎖死管理員**：採用 **混合模式（Hybrid Mode）**——明確惡意特徵先短期暫封（30 分鐘、到期自動解除且可一鍵解封），容易誤報的可疑事件則附上 **Self / Partner / Environment 三重透明簽核卡**，交由 **0 號節點（人類管理員）** 在網頁後台按「核准暫封」或「忽略誤報」；內建管理員 IP 白名單永不自動封鎖。
3. **每天自動交出可驗證的雙份報告**：所有攔截、簽核與解封都寫入 **SHA-256 防竄改審計日誌鏈**，並定時產出兩份清晰報告——**《每日伺服器防護報告》** 與 **《每日光之協定報告》**，且嚴格區分真實流量（`PROD`）與模擬演練（`[TEST]`）。

### 系統運作架構

```text
真實伺服器日誌（aaPanel Nginx /www/wwwlogs/*.log + Linux SSH auth.log）
   或 後台模擬器（自動標記 [TEST]）
        ↓
[第 1 層 · 硬邊界規則引擎]   SQLi / XSS / .env 路徑穿越 / RCE / 提示注入 / SSH 爆破 / 頻率異常
        ↓（正常流量直接放行，零 Token 消耗；僅異常送第 2 層）
[第 2 層 · Dify AI 威脅鏡像] 支援 Dify Chatflow (/chat-messages) 與 Workflow (/workflows/run)
                             未填 API Key 時自動透明降級為本機規則分析（絕不中斷）
        ↓
[第 3 層 · 光之協定 0 號節點閘道]
   ├─ 明確惡意特徵 → 短期暫封（30 分鐘）+ 白名單防鎖死 + 一鍵解封回滾
   ├─ 可疑／模糊事件 → 送入待審核佇列（Self / Partner / Environment 三重透明卡片）
   └─ 全量留痕 → 寫入 SHA-256 雜湊鏈防竄改日誌（data/audit.jsonl）
        ↓
[第 4 層 · Nuxt 4.7.1 儀表板 & 每日雙報告]
   ├─ 每日伺服器防護報告（defense-YYYY-MM-DD.md）
   └─ 每日光之協定報告（light-protocol-YYYY-MM-DD.md）
```

---

## 二、快速上手：本機 3 分鐘跑起來

需求：**Node.js 22.22.3+ 或 24.15.0+**（無需安裝資料庫、無需 Docker）。

```bash
# 1. 下載專案
git clone https://github.com/brian0731/light-shield.git
cd light-shield

# 2. 複製環境設定檔（可先不填 DIFY_API_KEY，會自動啟用本機降級模式）
cp .env.example .env

# 3. 跑一次核心單元測試（6 項全過代表環境健康）
npm test

# 4. 安裝依賴並啟動本機開發儀表板
npm install
npm run dev
```

開啟瀏覽器訪問 `http://localhost:3030`，即可立即體驗：
- 點擊「**1. 即時流量／攻擊模擬檢核**」的 5 個預設按鈕（預設勾選 `[TEST]`，與真實流量清楚區隔）。
- 在「**2. 待 0 號節點簽核佇列**」檢視三重透明卡片並核准暫封或標記誤報。
- 在「**3. 生效中暫封名單**」測試一鍵解封回滾。
- 在「**4. 每日雙報告中心**」點擊「**立即產出今日雙報告**」，直接預覽並下載 `.md` 報告。

---

## 三、串接你的 Dify AI（支援 Chatflow 與 Workflow）

本專案內建兩份可直接複製貼上的 Dify Prompt 設定手冊：
- **Dify 聊天流（Chatflow，推薦）**：見 [`deploy/dify-chatflow-prompt.md`](deploy/dify-chatflow-prompt.md)（內含抗提示注入 `<untrusted_request_data>` 隔離設計，`.env` 設 `DIFY_MODE=chat`）
- **Dify 工作流（Workflow）**：見 [`deploy/dify-workflow-prompt.md`](deploy/dify-workflow-prompt.md)（`.env` 設 `DIFY_MODE=workflow`）

在 `.env` 填入你的 `DIFY_API_URL`、`DIFY_API_KEY` 與 `DIFY_MODE` 後，執行一鍵連線測試（自動遮蔽金鑰，不洩漏密鑰）：

```bash
node tests/test-dify-live.mjs
```

看到 `"connected": true` 即代表串接成功。

---

## 四、aaPanel 免 Docker 正式部署、自動查 Log 與自動排查

完整逐欄填寫圖文步驟請見：[**`deploy/AAPANEL-NODE-PROJECT.md`**](deploy/AAPANEL-NODE-PROJECT.md)

### 上線重點速覽
1. **伺服器建置**（切記勿上傳 Windows 的 `node_modules/` 與 `.output/`）：
   ```bash
   cd /www/wwwroot/node/light-shield
   cp .env.example .env   # 填入 Dify、ADMIN_ALLOWLIST_IPS、CRON_SECRET
   npm install
   npm run build
   chown -R www:www /www/wwwroot/node/light-shield/data
   ```
2. **aaPanel → Website → Node Project**：
   - Run opt 選 `start`（對應 `node --env-file-if-exists=.env .output/server/index.mjs`，會自動讀 `.env`）
   - Port 填 `3030`，Run user 選 `www`，綁定網域並開啟 SSL + 管理後台 Password Access（或 Nginx IP 白名單）。
3. **開啟兩條 aaPanel Cron（計畫任務）達成全自動閉環（含全站 Nginx 封鎖同步）**：
   - **每 1～5 分鐘自動增量查真實 Server Log（Nginx + SSH）並同步全站 Nginx 封鎖清單**：
     ```bash
     export SHIELD_URL="http://127.0.0.1:3030"
     node /www/wwwroot/node/light-shield/deploy/aapanel-log-collector.mjs
     bash /www/wwwroot/node/light-shield/deploy/aapanel-sync-nginx-blocks.sh
     ```
     > 只要在 aaPanel Nginx 主設定的 `http { ... }` 加入一行 `include /www/wwwroot/node/light-shield/data/nginx-blocklist.conf;`，暫封名單就會自動套用到整台伺服器的所有網站與所有頁面（嚴格排除管理員白名單與 `[TEST]` 模擬 IP，重載前自動跑 `nginx -t`）。
   - **每天 00:01 自動產出含日期的每日雙報告（`defense-YYYY-MM-DD.md` / `light-protocol-YYYY-MM-DD.md`）**：
     ```bash
     bash /www/wwwroot/node/light-shield/deploy/aapanel-daily-report.sh
     ```
     > 腳本會自動讀取 `.env` 的 `CRON_SECRET` 並以當天日期命名檔案（若要在 `00:01` 結算前一天日期，加上 `export REPORT_DATE="$(date -d yesterday +%F)"`）。
   - **每天 03:30 自動同步近 1 年 Node.js / MySQL / PHP / Nginx 官方漏洞情報庫至 MySQL**：
     ```bash
     bash /www/wwwroot/node/light-shield/deploy/aapanel-sync-cve-intel.sh
     ```
4. **8 合 1 一鍵自動排查**（遇 502、權限或 Dify 異常時直接執行）：
   ```bash
   bash deploy/aapanel-diagnose.sh
   ```

---

## 五、專案目錄與 API 總覽

| 檔案 / API | 用途 |
| :--- | :--- |
| `app/app.vue` | Nuxt 4.7.1 0 號節點儀表板介面 |
| `server/utils/shieldCore.mjs` | 第 1 層規則引擎（SQLi / XSS / `.env` / RCE / 提示注入 / SSH 爆破 + 白名單防鎖死） |
| `server/utils/difyClient.mjs` | 第 2 層 Dify Chatflow / Workflow 客戶端與透明降級機制 |
| `server/utils/auditStore.mjs` | 本地持久化狀態與 SHA-256 防竄改審計日誌鏈 |
| `server/utils/reportBuilder.mjs` | 每日雙報告產生器（區分 `PROD` 與 `[TEST]`） |
| `POST /api/inspect` | 送入請求／日誌進行檢核與 AI 分析（支援 `isTest: true/false`） |
| `POST /api/approvals/:id` | 0 號節點核准暫封（`APPROVE`）或標記誤報（`DISMISS`） |
| `DELETE /api/blocks/:ip` | 0 號節點手動一鍵解封回滾（同步更新 Nginx 封鎖清單） |
| `POST /api/blocks/sync-nginx` | 清理過期暫封並重整 `data/nginx-blocklist.conf`（供 aaPanel Cron 安全重載 Nginx） |
| `POST /api/reports/generate` | 產出今日雙報告（支援 `x-cron-secret` 供 aaPanel Cron 呼叫） |
| `GET /api/reports/latest` | 讀取最新每日防護報告與光之協定報告 |

---

## 六、誠實邊界聲明（鏡像與清明）

本專案依循《光之協定》誠實揭露能力邊界：
- **能有效做到**：即時攔截 Light Shield 應用層常見注入與掃描、每 5 分鐘自動巡檢 aaPanel Nginx + SSH 異常並交由 Dify 研判、保留防竄改審計日誌與每日雙報告、防範管理員被自動誤鎖。
- **無法單獨取代**：系統與套件安全補丁（Unattended Upgrades）、底層 Linux 防火牆（UFW / Fail2ban）與外層抗 DDoS WAF（如 Cloudflare）。沒有任何單一軟體或 AI 能保證擋下 99.9% 所有未知零時日攻擊，請將本工具作為**縱深防禦與人類主權稽核層**的一部分使用。

---

## 相關專案與授權

- 旗艦底座規範與 CLI：[brian0731/light-protocol](https://github.com/brian0731/light-protocol)
- 授權條款：[MIT License](LICENSE)
