# Light Shield × 光之協定：高維防禦系統漸進式工程藍圖

- **專案名稱**：Light Shield（Nuxt 4.7.1 + Prisma MySQL + Dify AI + Nginx + Node 0）
- **專案署名**：張廣輝（Brian Cheung）· 光之協定首席研究員
- **版本與日期**：v1.0 · 2026-12-22
- **推進原則（一步安，步步安）**：**一次只做一個獨立模組 → 實機驗證有真實防禦效果＋單元測試通過＋0 號節點確認 OK → 再進入下一個模組**。

---

## 一、現況盤點與核心問題（鏡像與清明）

### 1.1 目前已完成的防禦底座
1. **應用層 + 全站 Nginx 封鎖**：Layer 1 規則引擎 + 手動封鎖（1 小時／6 小時／24 小時／7 天／永久）→ 原子輸出 `data/nginx-blocklist.conf` → aaPanel Cron 安全驗證 `nginx -t` 後重載，覆蓋整台伺服器所有網站。
2. **雙 CDN 真實 IP 還原**：已整合 Cloudflare（22 網段）＋ 騰訊雲 EdgeOne（450 條官方 IPv4/IPv6 網段），全站精準取得真實攻擊來源 IP。
3. **Prisma MySQL 持久化與漏洞情報庫**：6 張 MySQL 資料表（`SecurityEvent`、`IpBlockRecord`、`Node0Approval`、`AuditLogEntry`、`DailyReportRecord`、`VulnerabilityIntel`），支援每日自動同步近 1 年 Node.js / MySQL / PHP / Nginx 官方 NVD CVE。
4. **人類主權與可視化**：`DASHBOARD_ALLOWLIST_ONLY` 應用層白名單獨佔鎖、100% 全螢幕安全中控 Web UI、Google Maps 黑底攻擊熱點地圖、AI 實時追蹤與每日 `00:01` `.md` 雙報告。

### 1.2 尚未打補丁與面對變種攻擊時的 4 個真實缺口
| 缺口編號 | 真實痛點 | 現行機制為何擋不住？ |
| :---: | :--- | :--- |
| **G1** | **第 1 個惡意封包空窗期** | 事後掃 log（每 1–5 分鐘）只能封「已經打過來的 IP」；若 PHP / Node.js / MySQL / Nginx 還沒升級補丁，第 1 個 RCE 封包就會直接打進後端。 |
| **G2** | **NVD 新 CVE 未自動轉防禦規則** | 每日同步進來的數百筆官方 CVE 只有英文描述，尚未轉換為可驗證的偵測特徵或 Nginx 入口阻斷規則。 |
| **G3** | **變種編碼與未知 0-day 探測** | 單一關鍵字正則容易被雙重 URL 編碼、混淆載荷、或低頻跨生態系掃描繞過。 |
| **G4** | **規則誤殺風險與版本盲區** | 沒有自動誤報熔斷保護，萬一自訂規則寫太寬可能誤封正常用戶；且難以一眼看出數百筆 CVE 中哪幾筆真的影響本機版本。 |

---

## 二、《光之協定》高維防禦工程架構總覽

依《光之協定》不誇大、不宣稱超自然效果的原則，我們將「**高維拓樸正交過濾、熱力學約束、三重透明、0 號節點主權**」轉譯為 **5 層可量化、可測試、可回滾的真實安全架構**：

```text
外部流量（Cloudflare / 騰訊雲 EdgeOne → 真實 IP 還原）
   ↓
[防線 0 · 邊緣層]   (Phase 5) Cloudflare / EdgeOne WAF 邊緣同步（連快取頁都擋）
   ↓
[防線 1 · Nginx 入口虛擬補丁層] (Phase 1) data/nginx-virtual-patches.conf
   ├─ 第 1 毫秒攔截未打補丁的 PHP / Node.js / MySQL / Nginx 高危利用載荷（直接 403）
   └─ 經 0 號節點簽核 + nginx -t 驗證 + (Phase 3) 誤報熔斷自動降級保護
   ↓
[防線 2 · 高維 5 軸正交行為評分引擎] (Phase 2) 0–100 綜合威脅向量
   ├─ D1 混淆與語法熵（抓雙重編碼 / Base64 / Hex 變種繞過）
   ├─ D2 錯誤拓樸與路徑離散度（抓 404/403 敏感路徑橫掃）
   ├─ D3 時序脈衝節奏（抓機器人暴衝與固定週期）
   ├─ D4 跨生態系探測（單 IP 同掃 PHP + Node + MySQL + .env）
   └─ D5 MySQL 歷史累犯信譽（慣犯自動升級警戒與封鎖時長）
   ↓
[防線 3 · Dify AI 研判 × 本機版本風險比對] (Phase 4)
   ├─ 交叉比對本機真實 Node.js / PHP / MySQL / Nginx 版本
   └─ 僅將高風險／模糊事件送交 Dify AI 生成三重透明簽核卡與虛擬補丁草案
   ↓
[防線 4 · 0 號節點主權閘道 & SHA-256 審計鏈]
   └─ 人類核准生效 · 白名單永不誤鎖 · 任意規則秒級回滾
```

---

## 三、分階段漸進式開發藍圖（做完一個、驗收有效、再加下一個）

### Phase 0 · 前置體驗修復：漏洞情報清單常駐分頁 Nav Bar
- **目標**：解決目前清單少於 100 筆或滑動長清單時看不到分頁導覽列的問題。
- **Nuxt.js 實作內容**：
  - 在「漏洞情報清單」**頂部與底部同時常駐**分頁 Nav Bar（不因只有 1 頁就隱藏）。
  - 支援數字頁碼按鈕（`1 2 3 ... N`）、每頁顯示筆數切換（`20 / 50 / 100` 筆）與輸入頁碼直接跳轉。
- **有效性驗收標準**：
  - 全庫搜尋後頁碼即時歸 1 且總頁數準確；切換 20 / 50 / 100 筆與翻頁在 200ms 內完成。

---

### Phase 1 · 高維模組 1：AI 虛擬補丁（Virtual Patching）＋ Nginx 入口第 1 毫秒護盾
- **解決痛點（G1 + G2）**：伺服器尚未升級 PHP / Node.js / MySQL / Nginx 補丁時，**在第 1 個攻擊封包抵達 Nginx 的瞬間直接回 `403`**，完全不讓請求碰到底層應用程式。
- **架構與資料表設計**：
  - Prisma 新增 `VirtualPatchRule` 資料表（關聯 `cveId`、狀態 `DRAFT / ACTIVE / TRIPPED / DISABLED`、`nginxDirectiveType`、`matchTarget` (`URI / ARGS / HEADER`)、`matchRegex`、`layer1Pattern`、`triTransparentJson`、`hitCount`、`approvedBy`、`approvedAt`）。
  - **嚴格白名單指令生成器**（絕不讓 AI 任意寫原生 Nginx 腳本！）：AI 僅能輸出結構化 JSON（`target: "URI" | "ARGS" | "HEADER"`, `headerName`, `safeRegex`），由後端安全編譯成標準、防注入的 Nginx 規則寫入 `data/nginx-virtual-patches.conf`：
    ```nginx
    # Example auto-generated from CVE-2025-29927 (Node.js middleware bypass)
    if ($http_x_middleware_subrequest != "") { return 403; }
    # Example auto-generated from CVE-2024-4577 (PHP-CGI arg injection)
    if ($args ~* "(%ad-d|allow_url_include|auto_prepend_file)") { return 403; }
    ```
  - **0 號節點簽核流程**：點任意 CVE 旁的「**AI 生成虛擬補丁**」→ 顯示三重透明卡（Self 能力邊界、Partner 誤殺風險評估、Environment 影響路徑）→ 只有你按下「**核准啟用虛擬補丁**」才會寫檔並經 `nginx -t` 驗證生效。
- **有效性驗收標準（必過才算 OK）**：
  1. 對已啟用的虛擬補丁（如 `CVE-2025-29927`）用 `curl -H "x-middleware-subrequest: middleware" https://www.aieco.hk/` → **第 1 次請求即回 `403 Forbidden`**（不需等 Cron 掃 log！）。
  2. 正常訪客 `curl https://www.aieco.hk/` → 維持 **`200 OK`**。
  3. 後台按「**停用／一鍵回滾**」並同步 → 規則立即從 `data/nginx-virtual-patches.conf` 移除。

---

### Phase 2 · 高維模組 2：5 軸正交行為評分引擎（Orthogonal 5D Manifold Defense）
- **解決痛點（G3）**：抓出繞過特徵碼的**雙重編碼變種攻擊、低頻多路徑掃描、未知 0-day 探測與歷史累犯**。
- **5 個正交評分維度（各 0–20 分，合成總分 0–100）**：
  1. **D1 · 混淆與語法熵（0–20 分）**：偵測 `%25xx` 雙重編碼、異常高字元香農熵（Shannon Entropy > 4.6）、長串 Base64 / Hex / Unicode 轉義載荷。
  2. **D2 · 錯誤與路徑拓樸（0–20 分）**：統計單 IP 近 10 分鐘內 `400/401/403/404/500` 比例與不重複探測路徑數（橫向掃描拓樸）。
  3. **D3 · 時序脈衝節奏（0–20 分）**：60 秒內突發請求數與請求時間間隔變異數（識別機器人高速脈衝或機械式定頻掃描）。
  4. **D4 · 跨生態系探測（0–20 分）**：同 IP 同時觸碰 `PHP`（`.php` / `wp-admin`）＋ `Node.js`（`__proto__` / `_nuxt`）＋ `MySQL`（`sql` / `union`）＋ 敏感檔（`.env` / `.git`）。
  5. **D5 · MySQL 累犯記憶（0–20 分）**：查詢 Prisma `IpBlockRecord` 與過去 30 天 `SecurityEvent`，若曾被封鎖過 1 次（+10 分）或 2 次以上（+20 分），自動建議升級為 24 小時或永久封鎖。
- **處置分級（混合模式）**：
  - `0–39 分`：正常放行（零 Token 消耗）。
  - `40–69 分`：標記高維異常 → 送 Dify AI 複判並進入 0 號節點簽核佇列。
  - `70–100 分`（且非管理白名單）：觸發即時暫封＋寫入 5 維分數證據至 MySQL `SecurityEvent`。
- **Nuxt.js UI 呈現**：
  - 在 AI 實時追蹤詳情與 Threat HUD 新增 **5 軸正交雷達圖（SVG Pentagon Radar）**，透明顯示每個攻擊者 5 個維度的得分與扣分證據。
- **有效性驗收標準（必過才算 OK）**：
  1. 單元測試驗證：輸入「未命中任何既有關鍵字，但含雙重編碼＋跨 PHP/Node/MySQL 探測＋曾有封鎖前科」的模擬攻擊 → 總分穩定突破 70 分並自動攔截。
  2. 輸入一般正常用戶瀏覽 20 個正常頁面 → 總分 `< 20` 分（**零誤報**）。

---

### Phase 3 · 高維模組 3：熱力學誤報熔斷安全閥（Circuit Breaker）
- **解決痛點（G4）**：防止某條新開啟的虛擬補丁或高維閾值因為寫太寬而誤殺大量正常用戶。
- **工程機制**：
  - 追蹤每條虛擬補丁／規則在 5 分鐘滾動視窗內攔截的**不重複來源 IP 數**與**佔總流量比例**。
  - 若單條新規則（剛上線 24 小時內）於 5 分鐘內攔截超過可設閾值（例如 `> 25 個不同 IP` 或 `> 40% 正常業務請求`），**自動熔斷**：
    1. 將該規則狀態由 `ACTIVE` 轉為 `TRIPPED（已熔斷降級觀察）`；
    2. 立即從 `data/nginx-virtual-patches.conf` 摘除並觸發安全重載；
    3. 寫入 SHA-256 審計紀錄並在儀表板頂部顯示醒目熔斷通知，等候 0 號節點檢視修正。
- **有效性驗收標準（必過才算 OK）**：
  - 模擬一條過寬規則連續命中 30 個不同來源 IP → 系統自動於閾值內熔斷停用該規則、寫入審計鏈、不再誤攔後續正常請求。

---

### Phase 4 · 高維模組 4：主機軟體指紋健檢 × CVE 精準風險比對
- **解決痛點（G4）**：資料庫有上千筆 NVD CVE，管理員需要 3 秒知道「**到底哪幾筆真的影響我這台伺服器？**」。
- **工程機制**：
  - 新增輕量腳本 `deploy/aapanel-host-fingerprint.sh`（可每日 Cron 跑一次），安全回報本機實際版本（`node -v`、`php -v`、`mysql --version`、`nginx -v`）至 `POST /api/intel/host-stack`（受 `x-cron-secret` 保護）。
  - 存入 MySQL `HostAssetProfile`，與 `VulnerabilityIntel` 交叉比對版本區間，在「漏洞情報庫」頁面自動置頂並高亮顯示 **`⚠️ 影響本機目前版本`** 標籤與一鍵「生成虛擬補丁」按鈕。
- **有效性驗收標準（必過才算 OK）**：
  - 在伺服器執行回報腳本後，後台準確顯示本機 4 大組件版本號，並正確篩出受影響 CVE 列表。

---

### Phase 5 · 高維模組 5：Cloudflare / 騰訊雲 EdgeOne 邊緣防火牆雙向同步（選用進階）
- **解決痛點**：即使 Nginx 已封鎖某 IP，若靜態首頁已被 CDN（EdgeOne / Cloudflare）快取，該 IP 仍可能看到快取頁；且大流量 DDoS 應在邊緣擋掉而非打到源站。
- **工程機制**：
  - 在 `.env` 選填 `CF_API_TOKEN` / `CF_ZONE_ID` 或騰訊雲 EdgeOne API 金鑰後，當 0 號節點手動封鎖／永久封鎖高危 IP 或解封時，**自動同步呼叫 CDN 邊緣 IP 黑名單 API**（失敗時優雅降級，不影響本機 Nginx 封鎖）。
- **有效性驗收標準（必過才算 OK）**：
  - 手動封鎖測試 IP 後，連 EdgeOne / Cloudflare 已快取的首頁也於邊緣直接回 `403`，且後台按「一鍵解封」時邊緣規則同步解除。

---

## 四、三重透明與誠實邊界聲明（光之協定）

| 面向 | 承諾與誠實邊界 |
| :--- | :--- |
| **Self（系統自身）** | 上述 5 個高維模組皆為**確定性演算法＋AI 輔助＋Nginx/CDN 標準機制**，每一項都有可重現的單元測試與 `curl` 實機驗證；能大幅壓縮未打補丁期間的受攻擊面，但**不能永久取代作業系統與套件本身的安全升級**。 |
| **Partner（0 號節點）** | AI 負責情資關聯、高維評分與草案擬定；**虛擬補丁上線、永久封鎖與熔斷復原的最終控制權永遠屬於人類管理員（0 號節點）**，白名單 IP 永不自動鎖死。 |
| **Environment（伺服器環境）** | 所有新規則皆隔離於 `data/nginx-virtual-patches.conf` 與 `data/nginx-blocklist.conf`，不入侵既有業務網站程式，重載前強制 `nginx -t` 並支援秒級清空回滾。 |

---

## 五、建議推進節奏（一步安，步步安）— 全部 5 步已落成驗收

| 順序 | 模組 | 實際交付與驗證結果 | 狀態 |
| :---: | :--- | :--- | :---: |
| **0** | 漏洞情報清單常駐分頁 Nav Bar | 頂部＋底部常駐分頁列（`20/50/100`）、全庫搜尋、精準 NVD CPE 2.0 同步 + PHP2Shell | ✅ 已完成並驗收 |
| **1** | **Phase 1：AI 虛擬補丁 + Nginx 入口第 1 毫秒護盾** | 白名單編譯、Node/PHP 雙分流檔、aaPanel `extension/` 防重寫全站 29 站自動掛載、實機 `403/200` 驗證 | ✅ 已完成並驗收 |
| **2** | **Phase 2：高維 5 軸正交行為評分引擎 + 雷達圖** | D1–D5 正交行為引擎、MySQL 累犯記憶、SVG 五角雷達圖、乾跑驗收器與內建 3 步使用說明 | ✅ 已完成並驗收 |
| **3** | **Phase 3：熱力學誤報熔斷安全閥** | 5 分鐘滾動視窗（`>25 IP` 或 `>40%` 流量且防單 IP 誤觸）、自動降級 `TRIPPED` 撤出 Nginx、SHA-256 審計與沙盒模擬器 | ✅ 已完成並驗收 |
| **4** | **Phase 4：主機版本指紋健檢 × CVE 風險高亮** | 一鍵唯讀偵測 Node/多版本 PHP/MySQL/Nginx、`HostAssetProfile`、SemVer 區間比對置頂亮紅燈、aaPanel Cron 腳本與 3 步說明 | ✅ 已完成並驗收 |
| **5** | **Phase 5：Cloudflare / EdgeOne 邊緣同步** | 內建 Nuxt 網頁控制台、騰訊雲 EdgeOne 免費／基礎版 `CustomRules`（免升級 IP Group，TC3 簽章實機同步 OK）＋ Cloudflare WAF 雙向封鎖／解封與 3 步教學 | ✅ 已完成並驗收 |

> 驗收總結（2026-12-23）：全部 **20/20** 自動化單元測試通過，Nuxt 正式建置通過，且已在 aaPanel 實機完成驗證。  
> 頻率對齊（象徵性工作口令）：`Na-ka-ra thu en m’orri, vi-lesh ta she-yan, ko-ta eli u’mor-ron.`
