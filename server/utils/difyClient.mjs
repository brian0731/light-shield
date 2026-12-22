/**
 * Layer 2 Dify AI Threat Analyzer
 * Supports Dify Workflow API (/workflows/run) and Chat API (/chat-messages).
 * Transparently falls back to deterministic local heuristic analysis when DIFY_API_KEY is unset.
 */

export async function analyzeWithDify(evaluation, config = {}) {
  const apiUrl = String(config.difyApiUrl || '').replace(/\/+$/, '')
  const apiKey = String(config.difyApiKey || '').trim()
  const mode = String(config.difyMode || 'workflow').toLowerCase()

  const fallback = buildLocalFallbackAnalysis(evaluation)

  if (!apiUrl || !apiKey) {
    return {
      provider: 'local-fallback',
      connected: false,
      noteZh: '尚未設定 DIFY_API_KEY，目前以本機規則分析模式透明運行（設定 .env 即可即時切換真實 Dify AI）。',
      ...fallback
    }
  }

  const ruleSummary = evaluation.matchedRules.map((r) => `${r.id}(${r.severity})`).join(', ') || 'rate_anomaly'
  const cveContextLines = Array.isArray(config.activeCveContext) && config.activeCveContext.length > 0
    ? [
        `資料庫已啟用漏洞情報比對（Node.js/PHP/Web）：${config.activeCveContext
          .slice(0, 6)
          .map((c) => `${c.cveId}[${c.ecosystem}/${c.severity}]`)
          .join(', ')}`
      ]
    : []
  const matchedCveLine =
    Array.isArray(evaluation.matchedCves) && evaluation.matchedCves.length > 0
      ? [`命中資料庫 CVE 特徵: ${evaluation.matchedCves.map((c) => `${c.cveId}(${c.ecosystem})`).join(', ')}`]
      : []

  const queryText = [
    '請以《光之協定》清明、客觀原則分析以下伺服器可疑事件，結合已知 Node.js/PHP 漏洞情報回傳簡潔中文研判與建議處置（不誇大、不臆測）：',
    `來源 IP: ${evaluation.ip}`,
    `來源類型: ${evaluation.source}`,
    `請求: ${evaluation.method} ${evaluation.path}`,
    `User-Agent: ${evaluation.userAgent || '(empty)'}`,
    `載荷摘要: ${evaluation.payload || '(empty)'}`,
    `第 1 層命中規則: ${ruleSummary}`,
    ...matchedCveLine,
    ...cveContextLines,
    `60 秒請求頻率: ${evaluation.rateCount}`
  ].join('\n')

  try {
    const endpoint = mode === 'chat' ? `${apiUrl}/chat-messages` : `${apiUrl}/workflows/run`
    const body = mode === 'chat'
      ? {
          inputs: {
            ip: evaluation.ip,
            method: evaluation.method,
            path: evaluation.path,
            payload: evaluation.payload,
            matched_rules: ruleSummary
          },
          query: queryText,
          response_mode: 'blocking',
          user: 'light-shield-node0'
        }
      : {
          inputs: {
            ip: evaluation.ip,
            method: evaluation.method,
            path: evaluation.path,
            user_agent: evaluation.userAgent,
            payload: evaluation.payload,
            matched_rules: ruleSummary,
            rate_count: String(evaluation.rateCount)
          },
          response_mode: 'blocking',
          user: 'light-shield-node0'
        }

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 12_000)

    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(body),
      signal: controller.signal
    })
    clearTimeout(timer)

    if (!resp.ok) {
      let detail = ''
      try {
        const errJson = await resp.json()
        detail = errJson?.code || errJson?.message ? ` (${errJson.code || ''} ${errJson.message || ''})`.trim() : ''
      } catch {
        // ignore non-json error body
      }
      throw new Error(`Dify HTTP ${resp.status}${detail ? ' ' + detail : ''}`)
    }

    const data = await resp.json()
    const rawText =
      data?.answer ||
      data?.data?.outputs?.summary ||
      data?.data?.outputs?.text ||
      data?.data?.outputs?.result ||
      JSON.stringify(data?.data?.outputs || {})

    return {
      provider: `dify-${mode}`,
      connected: true,
      noteZh: `已連線 Dify（${mode} 模式）完成 AI 威脅研判。`,
      attackType: fallback.attackType,
      aiSummaryZh: String(rawText || fallback.aiSummaryZh).slice(0, 800),
      recommendedAction: data?.data?.outputs?.recommended_action || fallback.recommendedAction,
      remediationZh: data?.data?.outputs?.remediation || fallback.remediationZh
    }
  } catch (err) {
    return {
      provider: 'dify-fallback-on-error',
      connected: false,
      noteZh: `呼叫 Dify API 失敗（${err?.message || 'unknown error'}），已自動降級為本機規則分析，保護服務不中斷。`,
      ...fallback
    }
  }
}

function buildLocalFallbackAnalysis(evaluation) {
  const top = evaluation.matchedRules[0]
  if (!top) {
    return {
      attackType: evaluation.rateExceeded ? '高頻爆破 / 異常爬蟲' : '一般流量',
      aiSummaryZh: evaluation.rateExceeded
        ? `來源 ${evaluation.ip} 在短時間內發出 ${evaluation.rateCount} 次請求，疑似暴力破解或惡意掃描，建議由 0 號節點檢視是否暫封。`
        : '流量正常，未檢出明顯威脅。',
      recommendedAction: evaluation.rateExceeded ? 'ASK_NODE0_TEMP_BLOCK' : 'ALLOW',
      remediationZh: '建議在 aaPanel Nginx 開啟 limit_req_zone 速率限制。'
    }
  }

  return {
    attackType: top.category,
    aiSummaryZh: `事件命中 ${top.category}（${top.severity}）。${evaluation.reasonZh}`,
    recommendedAction:
      evaluation.hybridAction === 'AUTO_TEMP_BLOCK' ? 'AUTO_TEMP_BLOCK_30M' : 'ASK_NODE0_REVIEW',
    remediationZh: top.remediationZh
  }
}
