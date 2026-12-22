# aaPanel「Node.js Project」安裝與自動排查完整手冊

本手冊針對 **aaPanel 內建的 Website → Node Project（免 Docker）** 撰寫，照步驟操作約 5–10 分鐘即可完成部署與每日雙報告排程。

---

## 一、上傳前最重要提醒（避開最大坑）

> **千萬不要把 Windows 電腦裡的 `node_modules/`、`.nuxt/`、`.output/` 上傳到 Linux 伺服器！**
> 因為 Nuxt / Vite / Rollup 包含作業系統原生的二進位檔，必須在 Linux 伺服器上重新執行 `npm install` 與 `npm run build`。

請只上傳 `light-shield/` 內的原始碼與設定檔（`app/`、`server/`、`deploy/`、`tests/`、`package.json`、`nuxt.config.ts`、`tsconfig.json`、`.env.example`、`ecosystem.config.cjs`、`README.md`），或在伺服器上直接 `git clone`。

---

## 二、aaPanel「Node.js Project」安裝 6 步驟

### 步驟 1：安裝合適的 Node.js 版本
1. 登入 aaPanel → 左側點 **Website（網站）** → 上方切到 **Node Project**。
2. 點 **Node Version Manager** → 安裝 **Node `v22.22.3+` 或 `v24.15.0+`**（Nuxt 4.7.1 需求）。

### 步驟 2：準備專案目錄與 `.env`
1. 在 aaPanel **Files（檔案）** 建目錄 `/www/wwwroot/light-shield`，上傳專案檔（不含 `node_modules` / `.output`）。
2. 點選右上角 **Terminal（終端機）** 進入目錄並建立 `.env`：
   ```bash
   cd /www/wwwroot/light-shield
   cp .env.example .env
   ```
3. 編輯 `.env`，確認填入：
   ```env
   HOST=127.0.0.1
   PORT=3030
   DIFY_API_URL=http://aijob.singtu.hk/v1
   DIFY_API_KEY=你的實際Key
   DIFY_MODE=chat
   ADMIN_ALLOWLIST_IPS=127.0.0.1,::1,你的固定管理員IP
   CRON_SECRET=改成32位以上隨機字串
   TEMP_BLOCK_MINUTES=30
   ```

### 步驟 3：在伺服器上安裝套件並建置正式版
在 aaPanel 終端機執行：
```bash
cd /www/wwwroot/light-shield
npm install
npm run build
chown -R www:www /www/wwwroot/light-shield/data
```
> 若你的 VPS 記憶體只有 1GB–2GB，跑 `npm run build` 怕 OOM（記憶體不足），請先在 aaPanel **App Store → Linux Tools** 增加 **2GB Swap** 再建置。

### 步驟 4：在 aaPanel 建立 Node Project（逐欄對照填寫）
回到 **Website → Node Project → Add Node project**，照下表填寫：

| 欄位 | 填寫內容 | 說明 |
| :--- | :--- | :--- |
| **Path（專案目錄）** | `/www/wwwroot/light-shield` | 指向專案根目錄 |
| **Name（專案名稱）** | `light-shield` | 自訂識別名稱 |
| **Run opt（啟動方式）** | 選 `start`（對應 `node --env-file-if-exists=.env .output/server/index.mjs`） | 會自動載入 `.env`（不需在 aaPanel 手動逐條重打環境變數） |
| **Project port（連接埠）** | `3030` | 必須與 `.env` 的 `PORT=3030` 一致 |
| **Run user（執行身分）** | `www` | 最小權限原則，不要用 `root` 跑網頁服務 |
| **Node version** | 選剛剛裝的 `v22.22.3+` / `v24.15.0+` | 必須為 22+ |
| **Domain（網域）** | 例如 `shield.你的網域.com` | 讓 aaPanel 自動建立 Nginx 反向代理 |
| **Start on boot（開機自啟）** | 勾選開啟 | 確保伺服器重開後自動守護 |

按 **Confirm（提交）**，等待幾秒看到狀態變為 **Running（綠色執行中）** 即可！

### 步驟 5：加上安全鎖（SSL + 隱藏檔封鎖 + 管理員密碼）
1. 在該 Node Project 點 **Conf / SSL** → 申請免費 **Let's Encrypt SSL** 並開啟強制 HTTPS。
2. 在 **Site Directory / Password Access（密碼存取 / Basic Auth）** 為整個管理網域加上一組**管理員帳號密碼**（重要：避免陌生人直接打開你的 0 號節點儀表板！）。
3. 在 Nginx 設定檔加入隱藏檔封鎖（參考 [`deploy/nginx-aapanel.conf`](nginx-aapanel.conf) 的 `location ~ /\. { deny all; }`）。

### 步驟 6：設定每日 00:01 自動產出含日期雙報告（aaPanel Cron）
1. 左側點 **Cron（計畫任務）** → 新增 **Shell Script**：
   - **名稱**：`Light Shield 每日雙報告`
   - **執行週期**：每天 **`00:01`**（00 時 01 分）
   - **腳本內容**（會自動讀取 `.env` 的 `CRON_SECRET`，產出 `defense-YYYY-MM-DD.md` 與 `light-protocol-YYYY-MM-DD.md`）：
     ```bash
     bash /www/wwwroot/node/light-shield/deploy/aapanel-daily-report.sh
     ```
     > 若希望在 00:01 產出前一天日期的檔案，改寫為 `REPORT_DATE="$(date -d yesterday +%F)" bash /www/wwwroot/node/light-shield/deploy/aapanel-daily-report.sh`。
2. 按一下該任務旁的 **Execute（立即執行）**，點 **Logs** 看到產出的 `.md` 檔案路徑即代表排程成功！

### 步驟 7（選用但強烈建議）：讓暫封名單生效到「整台伺服器所有網站／所有頁面」
預設暫封只作用在 Light Shield 自身的應用層。若要讓被暫封的真實攻擊 IP（`PROD`）**在整台 aaPanel 伺服器的所有網站、所有頁面直接回傳 `403 Forbidden`**（同時絕不封鎖 `ADMIN_ALLOWLIST_IPS` 管理員與 `[TEST]` 模擬測試 IP）：

1. 先確認 `data/nginx-blocklist.conf` 已存在（訪問一次 Light Shield 儀表板或執行一次下方同步腳本就會自動建立）。
2. 在 aaPanel → **App Store → Nginx → Setting → Config File（設定檔）**，找到 `http {` 區塊，在裡面的 `include /www/server/panel/vhost/nginx/*.conf;` 附近加入**一行**：
   ```nginx
   include /www/wwwroot/light-shield/data/nginx-blocklist.conf;
   ```
   > 若你的安裝路徑是 `/www/wwwroot/node/light-shield`，請將路徑改成實際目錄。
3. 在 aaPanel **Cron（計畫任務）** 將每 1～5 分鐘巡檢腳本設為（先掃日誌、再安全同步 Nginx）：
   ```bash
   export SHIELD_URL="http://127.0.0.1:3030"
   node /www/wwwroot/light-shield/deploy/aapanel-log-collector.mjs
   bash /www/wwwroot/light-shield/deploy/aapanel-sync-nginx-blocks.sh
   ```
   - 腳本只有在清單變動時才會先跑 `nginx -t` 檢查、通過後執行 `nginx -s reload`；若語法異常會自動回滾，且完全不動 SSH／iptables，不怕鎖死伺服器。
   - **一鍵緊急清空封鎖（萬一誤封）**：執行 `printf '# emergency reset\n' > /www/wwwroot/light-shield/data/nginx-blocklist.conf && /www/server/nginx/sbin/nginx -s reload`。
   - **Cloudflare / CDN 提醒**：若網站前方有掛 Cloudflare 或其他反向代理，請務必在 Nginx 設定 `set_real_ip_from` + `real_ip_header CF-Connecting-IP;`，避免把 CDN 節點 IP 誤判為攻擊來源。

---

## 三、一鍵自動排查（Auto-Diagnose）

只要安裝後打不開網頁、502 報錯、或懷疑 Dify 沒連上，在 aaPanel 終端機執行這一行：

```bash
cd /www/wwwroot/light-shield
bash deploy/aapanel-diagnose.sh
```

它會自動逐項檢測 **8 大環節** 並直接告訴你哪一項 `[FAIL]` 與修復指令：
1. Node.js 版本是否符合 Nuxt 4.7.1（`22+`）
2. `.env` 是否存在、`DIFY_API_URL` / `DIFY_API_KEY` / `DIFY_MODE` / `CRON_SECRET` 狀態（自動遮蔽金鑰）
3. `.output/server/index.mjs` 是否已建置完成
4. `data/` 與 `data/reports/` 寫入權限是否正確（防 `www` 無權限報錯）
5. `127.0.0.1:3030` 是否真的在監聽
6. 本機 `/api/overview` 是否回傳 `200 OK`
7. `npm test` 核心測試 + `node tests/test-dify-live.mjs` 真實 Dify API 連通測試
8. `nginx -t` 反向代理設定語法是否正常

---

## 四、aaPanel Node Project 最常見 6 大問題速查表

| 症狀 | 最常見原因 | 立即修復方法 |
| :--- | :--- | :--- |
| **網站顯示 502 Bad Gateway** | Node 專案沒啟動、或埠號與 `.env` 不一致 | 打開 Node Project → **Project Log** 看錯誤；確認專案 Port 與 `.env` 都是 `3030` |
| **啟動報錯找不到 `.output/server/index.mjs`** | 忘記先建置、或建置中途 OOM 失敗 | 先加 2GB Swap，執行 `npm run build` 後再點 Restart |
| **介面點按鈕報錯 `EACCES: permission denied`** | 用 `root` 跑過測試建了 `data/`，導致 `www` 無法寫入 | 執行 `chown -R www:www /www/wwwroot/light-shield/data` 後重啟 |
| **Dify 狀態顯示「本機規則降級模式」或 HTTP 400** | Chatflow 誤設 `DIFY_MODE=workflow` 或沒設 `.env` | 改為 `DIFY_MODE=chat`，執行 `node tests/test-dify-live.mjs` 驗證 |
| **Nginx 改完設定後網站打不開** | Nginx 設定檔語法打錯 | 執行 `nginx -t` 看錯誤行號並修正 |
| **Cron 執行回傳 `401 Unauthorized`** | Cron 腳本的 `CRON_SECRET` 與 `.env` 不一致 | 確認兩邊字串完全相同（注意前後不要多空白） |
