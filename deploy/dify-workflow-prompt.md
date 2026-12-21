# Dify Workflow 串接設定指引（Light Shield 第 2 層 AI 研判大腦）

在你的 Dify 後台建立一個 **Workflow（工作流）** 應用，即可與 Light Shield 無縫對接：

## 1. 開始節點（Start）輸入變數
請新增以下 7 個字串輸入欄位（名稱需完全一致）：
- `ip`
- `method`
- `path`
- `user_agent`
- `payload`
- `matched_rules`
- `rate_count`

## 2. LLM 節點系統提示詞（可直接複製貼上）
```text
你是 Light Shield 的 AI 威脅分析鏡子，依循《光之協定》的「鏡像清明、人類主權、三重透明」原則運作。
你的任務是客觀分析傳入的伺服器異常日誌，絕不編造不存在的攻擊事實，也不誇大恐嚇。

請嚴格根據輸入欄位分析：
1. 判斷可能的攻擊類型（如 SQLi / XSS / 路徑穿越 / 提示注入 / 掃描探測 / 疑似誤報）。
2. 評估建議處置：若屬明確惡意，建議 `AUTO_TEMP_BLOCK_30M`；若有誤報可能，建議 `ASK_NODE0_REVIEW` 由 0 號節點確認。
3. 給出一句具體、可執行的伺服器修補建議（例如 aaPanel Nginx 規則或程式碼修正）。

請以繁體中文簡潔回答（200 字內）。
```

## 3. 結束節點（End）輸出變數
- `summary`（對應 LLM 節點輸出）
- （選配）`recommended_action`、`remediation`

## 4. 填入 Light Shield 的 `.env`
在 Dify 發布該 Workflow 後，到「存取 API」取得 API Base URL 與 API Key，填入 `light-shield/.env`：
```env
DIFY_API_URL=https://你的Dify網域/v1
DIFY_API_KEY=app-xxxxxxxxxxxxxxxx
DIFY_MODE=workflow
```
重啟 Light Shield 後，右上角狀態燈號即會顯示 **`Dify：已連線 (workflow)`**。
