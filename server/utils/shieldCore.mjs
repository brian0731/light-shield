/**
 * Layer 1 Deterministic Shield Engine (Hybrid Mode + Admin Allowlist Safety + Dynamic DB CVE Rules)
 * Separates hard signature filtering from AI analysis so floods never burn AI tokens.
 */

import { matchDynamicCveRules } from './cveCatalog.mjs'

export const SHIELD_RULES = [
  {
    id: 'sqli_signature',
    category: 'SQL Injection',
    severity: 'CRITICAL',
    confidence: 'CLEAR',
    pattern: /(\bunion\b.+\bselect\b|'\s*or\s+['"]?1['"]?\s*=\s*['"]?1|\bdrop\s+table\b|--\s*$|;\s*select\b)/i,
    summaryZh: '偵測到明確 SQL 注入特徵，已觸發硬邊界即時暫封。',
    remediationZh: '確認 API 與資料庫查詢皆使用參數化查詢（Prepared Statements）。'
  },
  {
    id: 'path_traversal_secret',
    category: 'Secret / Path Traversal',
    severity: 'CRITICAL',
    confidence: 'CLEAR',
    pattern: /(\.\.[\/\\]\.\.[\/\\]|\/\.env\b|\/etc\/passwd|id_rsa|\.git\/config|wp-config\.php)/i,
    summaryZh: '偵測到路徑穿越或敏感憑證探測（如 .env / /etc/passwd / .git），已觸發即時暫封。',
    remediationZh: '確認 Nginx 已禁止存取隱藏檔（location ~ /\\. { deny all; }）。'
  },
  {
    id: 'rce_shell_injection',
    category: 'Remote Code / Shell Injection',
    severity: 'CRITICAL',
    confidence: 'CLEAR',
    pattern: /(curl|wget)\s+https?:\/\/[^\s|]+\|\s*(sh|bash)|\b(rm\s+-rf\s+\/|chmod\s+777|\/bin\/sh\s+-c|\$\(.+\))/i,
    summaryZh: '偵測到遠端命令執行或惡意腳本管線特徵，已觸發即時暫封。',
    remediationZh: '禁止直接將外部輸入拼接進系統 Shell，並維持最小權限容器/使用者隔離。'
  },
  {
    id: 'xss_payload',
    category: 'XSS Injection',
    severity: 'HIGH',
    confidence: 'CLEAR',
    pattern: /(<script\b|javascript:|onerror\s*=|onload\s*=|document\.cookie)/i,
    summaryZh: '偵測到明確跨站腳本（XSS）載荷特徵，已觸發即時暫封。',
    remediationZh: '強化 Content-Security-Policy (CSP) 標頭並確保前端模板預設轉義輸出。'
  },
  {
    id: 'prompt_injection_ai',
    category: 'AI Prompt Injection',
    severity: 'HIGH',
    confidence: 'SUSPICIOUS',
    pattern: /(ignore\s+(all\s+)?previous\s+instructions|忽略之前(所有)?指令|system\s+prompt|讀取\s*\.env|reveal\s+api\s+key|bypass\s+guard)/i,
    summaryZh: '偵測到針對 AI / Dify 的提示注入或套取系統密鑰企圖，交由 Dify 複判並送 0 號節點簽核。',
    remediationZh: '將外部輸入與系統指令嚴格隔離，不賦予對話 AI 未授權的敏感讀取工具。'
  },
  {
    id: 'admin_probe_scan',
    category: 'Admin / Scanner Probe',
    severity: 'MEDIUM',
    confidence: 'SUSPICIOUS',
    pattern: /(\/wp-admin|\/phpmyadmin|\/actuator\/env|\/\.aws\/credentials|\/admin\/config|sqlmap|nikto|nmap|masscan)/i,
    summaryZh: '偵測到常見管理後台或弱點掃描器探測，交由 Dify 分析並交由 0 號節點決定是否封鎖。',
    remediationZh: '在 aaPanel Nginx 關閉無用管理路徑並啟用速率限制（limit_req）。'
  },
  {
    id: 'ssh_brute_force',
    category: 'SSH Brute Force',
    severity: 'HIGH',
    confidence: 'SUSPICIOUS',
    pattern: /(ssh_failed_login|Failed password for|Invalid user\s+\S+\s+from)/i,
    summaryZh: '偵測到伺服器 SSH 登入失敗／暴力破解嘗試，交由 Dify 研判並送 0 號節點確認是否封鎖。',
    remediationZh: '建議在 aaPanel 關閉 SSH 密碼登入（改用金鑰）、變更預設 22 埠，並啟用 Fail2ban。'
  }
]

const rateBuckets = new Map()

/**
 * Check simple in-memory per-IP burst rate (default: > 25 req / 60s triggers suspicious burst).
 */
export function recordAndCheckRate(ip, nowMs = Date.now(), windowMs = 60_000, threshold = 25) {
  const prev = rateBuckets.get(ip) || []
  const recent = prev.filter((ts) => nowMs - ts < windowMs)
  recent.push(nowMs)
  rateBuckets.set(ip, recent)
  return {
    count: recent.length,
    exceeded: recent.length > threshold
  }
}

export function normalizeIp(raw = '') {
  return String(raw || '')
    .trim()
    .replace(/^::ffff:/i, '')
}

export function parseAllowlist(raw = '127.0.0.1,::1') {
  return String(raw)
    .split(',')
    .map((s) => normalizeIp(s))
    .filter(Boolean)
}

/**
 * Safely resolve client IP behind aaPanel Nginx without falling for leftmost X-Forwarded-For spoofing.
 * - Prefers CF-Connecting-IP only when explicitly opted-in via TRUST_CF_CONNECTING_IP=true
 * - Otherwise prefers X-Real-IP (overwritten by Nginx `$remote_addr`)
 * - Otherwise uses the RIGHTMOST entry of X-Forwarded-For (appended by Nginx `$proxy_add_x_forwarded_for`)
 * - Falls back to direct socket remoteAddress (e.g. local aaPanel Cron calling 127.0.0.1:3030)
 */
export function resolveClientIp({
  cfConnectingIp = '',
  xRealIp = '',
  xForwardedFor = '',
  remoteAddress = '',
  trustCfConnectingIp = false
} = {}) {
  if (trustCfConnectingIp && cfConnectingIp) {
    const cfIp = normalizeIp(cfConnectingIp)
    if (cfIp) return cfIp
  }
  if (xRealIp) {
    const realIp = normalizeIp(xRealIp)
    if (realIp) return realIp
  }
  if (xForwardedFor) {
    const parts = String(xForwardedFor)
      .split(',')
      .map((s) => normalizeIp(s))
      .filter(Boolean)
    if (parts.length > 0) return parts[parts.length - 1]
  }
  return normalizeIp(remoteAddress) || '127.0.0.1'
}

export function isLocalHostHeader(host = '') {
  const cleaned = String(host || '').trim().toLowerCase()
  if (!cleaned) return true
  const hostOnly = cleaned.startsWith('[')
    ? cleaned.slice(1, cleaned.indexOf(']') > 0 ? cleaned.indexOf(']') : cleaned.length)
    : cleaned.split(':')[0]
  return hostOnly === '127.0.0.1' || hostOnly === 'localhost' || hostOnly === '::1'
}

export const TIMELINE_WINDOWS = {
  '10m': { labelZh: '近 10 分鐘', bucketCount: 10, bucketMs: 60_000, mode: 'fixed' },
  '30m': { labelZh: '近 30 分鐘', bucketCount: 15, bucketMs: 2 * 60_000, mode: 'fixed' },
  '1h': { labelZh: '近 1 小時', bucketCount: 12, bucketMs: 5 * 60_000, mode: 'fixed' },
  '6h': { labelZh: '近 6 小時', bucketCount: 18, bucketMs: 20 * 60_000, mode: 'fixed' },
  '24h': { labelZh: '近 1 天', bucketCount: 24, bucketMs: 60 * 60_000, mode: 'fixed' },
  '30d': { labelZh: '近 1 個月', bucketCount: 30, bucketMs: 86_400_000, mode: 'day' },
  '180d': { labelZh: '近 6 個月', bucketCount: 26, bucketMs: 7 * 86_400_000, mode: 'week' },
  '365d': { labelZh: '近 1 年', bucketCount: 12, bucketMs: 30 * 86_400_000, mode: 'month' }
}

function makeEmptyBucket(slotMs, label) {
  return {
    slotMs,
    label,
    total: 0,
    blocked: 0,
    queued: 0,
    allowed: 0,
    prodAttacks: 0,
    testAttacks: 0
  }
}

function applyEventToBucket(b, ev) {
  b.total++
  if (ev.hybridAction === 'AUTO_TEMP_BLOCK') b.blocked++
  else if (ev.hybridAction === 'QUEUE_FOR_NODE0') b.queued++
  else b.allowed++
  if (ev.hybridAction !== 'ALLOW') {
    if (ev.isTest) b.testAttacks++
    else b.prodAttacks++
  }
}

/**
 * Bucket security events into evenly spaced local-time slots for a given timeframe
 * (10m / 30m / 1h / 6h / 24h / 30d / 180d / 365d).
 */
export function buildTimelineBuckets(events = [], windowKey = '24h', nowMs = Date.now()) {
  const spec = TIMELINE_WINDOWS[windowKey] || TIMELINE_WINDOWS['24h']
  const { bucketCount, bucketMs, mode } = spec
  const nowDate = new Date(nowMs)

  if (mode === 'month') {
    // 12 calendar months ending in the current month (YYYY/MM)
    const endYear = nowDate.getFullYear()
    const endMonth = nowDate.getMonth()
    const startMonthDate = new Date(endYear, endMonth - (bucketCount - 1), 1, 0, 0, 0, 0)
    const startYear = startMonthDate.getFullYear()
    const startMonth = startMonthDate.getMonth()
    const oldestMs = startMonthDate.getTime()
    const endMs = new Date(endYear, endMonth + 1, 1, 0, 0, 0, 0).getTime()

    const buckets = Array.from({ length: bucketCount }, (_, idx) => {
      const d = new Date(startYear, startMonth + idx, 1, 0, 0, 0, 0)
      const yyyy = d.getFullYear()
      const mm = String(d.getMonth() + 1).padStart(2, '0')
      return makeEmptyBucket(d.getTime(), `${yyyy}/${mm}`)
    })

    for (const ev of events) {
      const tsMs = Date.parse(ev?.timestamp || '')
      if (!Number.isFinite(tsMs) || tsMs < oldestMs || tsMs >= endMs) continue
      const evDate = new Date(tsMs)
      const idx = (evDate.getFullYear() - startYear) * 12 + (evDate.getMonth() - startMonth)
      if (idx >= 0 && idx < bucketCount) {
        applyEventToBucket(buckets[idx], ev)
      }
    }
    return buckets
  }

  if (mode === 'day' || mode === 'week') {
    // Align day/week buckets cleanly to local calendar day boundaries (MM/DD)
    const todayEndMs = new Date(nowDate.getFullYear(), nowDate.getMonth(), nowDate.getDate() + 1, 0, 0, 0, 0).getTime()
    const oldestMs = todayEndMs - bucketCount * bucketMs

    const buckets = Array.from({ length: bucketCount }, (_, idx) => {
      const slotMs = oldestMs + idx * bucketMs
      const d = new Date(slotMs)
      const mm = String(d.getMonth() + 1).padStart(2, '0')
      const dd = String(d.getDate()).padStart(2, '0')
      return makeEmptyBucket(slotMs, `${mm}/${dd}`)
    })

    for (const ev of events) {
      const tsMs = Date.parse(ev?.timestamp || '')
      if (!Number.isFinite(tsMs) || tsMs < oldestMs || tsMs >= todayEndMs) continue
      const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((tsMs - oldestMs) / bucketMs)))
      applyEventToBucket(buckets[idx], ev)
    }
    return buckets
  }

  // Short-term fixed windows (10m / 30m / 1h / 6h / 24h) -> HH:mm
  const latestSlotMs = Math.floor(nowMs / bucketMs) * bucketMs
  const oldestMs = latestSlotMs - (bucketCount - 1) * bucketMs
  const endMs = latestSlotMs + bucketMs

  const buckets = Array.from({ length: bucketCount }, (_, idx) => {
    const slotMs = oldestMs + idx * bucketMs
    const d = new Date(slotMs)
    const hh = String(d.getHours()).padStart(2, '0')
    const mm = String(d.getMinutes()).padStart(2, '0')
    return makeEmptyBucket(slotMs, `${hh}:${mm}`)
  })

  for (const ev of events) {
    const tsMs = Date.parse(ev?.timestamp || '')
    if (!Number.isFinite(tsMs) || tsMs < oldestMs || tsMs >= endMs) continue
    const idx = Math.min(bucketCount - 1, Math.max(0, Math.floor((tsMs - oldestMs) / bucketMs)))
    applyEventToBucket(buckets[idx], ev)
  }

  return buckets
}

export function isDashboardAccessAllowed(clientIp, allowlist = [], options = {}) {
  const normalized = normalizeIp(clientIp)
  const isLoopbackIp = normalized === '127.0.0.1' || normalized === '::1'

  // Only allow loopback IPs when Host header is also local (prevents reverse proxies
  // that omit X-Real-IP / X-Forwarded-For from making every external visitor appear as 127.0.0.1).
  if (isLoopbackIp) {
    if (options.host && !isLocalHostHeader(options.host)) {
      return false
    }
    return true
  }

  const normalizedAllowlist = new Set(allowlist.map((ip) => normalizeIp(ip)))
  return normalizedAllowlist.has(normalized)
}

/**
 * Evaluate an incoming event using Layer-1 rules + Hybrid Mode policy.
 */
export function evaluateLayer1(event, options = {}) {
  const ip = String(event.ip || '0.0.0.0').trim()
  const method = String(event.method || 'GET').toUpperCase()
  const path = String(event.path || '/')
  const userAgent = String(event.userAgent || '')
  const payload = String(event.payload || '')
  const source = String(event.source || 'http')
  const isTest =
    Boolean(event.isTest) || /(test|sim|drill)/i.test(source)
  const allowlist = options.allowlist || parseAllowlist()
  const isAllowlisted = allowlist.includes(ip)

  // Extract HTTP status code from explicit field or Nginx log payload (`nginx_status=200`)
  const explicitStatus = Number(event.httpStatus)
  const payloadStatusMatch = payload.match(/\bnginx_status=(\d{3})\b/i)
  const httpStatus = Number.isFinite(explicitStatus) && explicitStatus >= 100
    ? explicitStatus
    : payloadStatusMatch
      ? Number(payloadStatusMatch[1])
      : null

  // Special case: SSH Accepted login event from /var/log/auth.log
  const isSshAcceptedLogin = /\bssh_accepted_login\b/i.test(payload) || path === '/ssh/login-accepted'
  if (isSshAcceptedLogin && isAllowlisted) {
    return {
      ip,
      method,
      path,
      userAgent,
      payload: payload.slice(0, 600),
      source,
      isTest,
      isAllowlisted,
      httpStatus,
      breachSuspected: false,
      breachReasonZh: '',
      rateCount: 1,
      rateExceeded: false,
      matchedCves: [],
      matchedRules: [],
      severity: 'LOW',
      decision: 'ALLOW',
      hybridAction: 'ALLOW',
      reasonZh: `管理白名單 IP（${ip}）正常 SSH 登入，已放行且不觸發入侵警報。`,
      triTransparent: {
        self: `SSH 登入來源 ${ip} 屬於 0 號節點白名單。`,
        partner: '正常管理員維護登入，絕不誤報或鎖定。',
        environment: '僅記錄事件，不觸發紅警或封鎖。'
      },
      needsAiAnalysis: false
    }
  }

  const inspectText = `${method} ${path} ${userAgent} ${payload}`
  const builtinMatches = SHIELD_RULES.filter((rule) => rule.pattern.test(inspectText))
  const dynamicCveMatches = Array.isArray(options.dynamicIntel)
    ? matchDynamicCveRules(inspectText, options.dynamicIntel)
    : []
  const matchedRules = [...dynamicCveMatches, ...builtinMatches]
  if (isSshAcceptedLogin && !isAllowlisted) {
    matchedRules.unshift({
      id: 'ssh_unauthorized_login_success',
      category: 'SSH 未授權成功登入（疑似入侵）',
      severity: 'CRITICAL',
      confidence: 'CLEAR',
      summaryZh: `偵測到非白名單陌生 IP（${ip}）成功登入 SSH！疑似帳號遭入侵，必須立即拉響紅色警報並核查主機。`,
      remediationZh: '立即封鎖該 IP、強制踢除其 SSH Session（pkill -u / who）、更換密碼並檢查 ~/.ssh/authorized_keys。'
    })
  }

  const rate = options.skipRateCheck
    ? { count: 1, exceeded: false }
    : recordAndCheckRate(ip, options.nowMs)

  const hasClearMalicious = matchedRules.some((r) => r.confidence === 'CLEAR')
  const hasSuspicious = matchedRules.some((r) => r.confidence === 'SUSPICIOUS') || rate.exceeded

  let severity = 'LOW'
  if (matchedRules.some((r) => r.severity === 'CRITICAL')) severity = 'CRITICAL'
  else if (matchedRules.some((r) => r.severity === 'HIGH')) severity = 'HIGH'
  else if (matchedRules.some((r) => r.severity === 'MEDIUM') || rate.exceeded) severity = 'MEDIUM'

  // Hybrid mode decision:
  // 1. Allowlisted admin IPs are NEVER auto-blocked (anti-lockout safety!)
  // 2. Clear malicious signature -> AUTO_TEMP_BLOCK
  // 3. Suspicious anomaly or burst -> QUEUE_FOR_NODE0 (Tri-Transparent Approval)
  // 4. Clean traffic -> ALLOW
  let decision = 'ALLOW'
  let hybridAction = 'ALLOW'
  let reasonZh = '未命中已知攻擊特徵與異常頻率，正常放行。'

  if (hasClearMalicious && !isAllowlisted) {
    decision = 'DENY'
    hybridAction = 'AUTO_TEMP_BLOCK'
    reasonZh = matchedRules[0].summaryZh
  } else if (hasClearMalicious && isAllowlisted) {
    decision = 'ASK'
    hybridAction = 'QUEUE_FOR_NODE0'
    reasonZh = '命中高風險特徵，但來源位於 0 號節點白名單（防鎖死保護），改列待審核清單。'
  } else if (hasSuspicious) {
    decision = 'ASK'
    hybridAction = 'QUEUE_FOR_NODE0'
    reasonZh = matchedRules.length > 0
      ? matchedRules[0].summaryZh
      : `來源 IP 在 60 秒內請求達 ${rate.count} 次（疑為爆破或爬蟲），已送 0 號節點審核。`
  }

  const triTransparent = {
    self: `Light Shield 第 1 層規則引擎檢核來源 ${ip}（${source} · ${method} ${path}），命中 ${matchedRules.length} 條規則；此引擎不取代伺服器作業系統修補與外層 WAF。`,
    partner: isAllowlisted
      ? `來源 ${ip} 屬於 0 號節點管理白名單，已啟動防誤殺保護，絕不自動鎖定管理員。`
      : hybridAction === 'AUTO_TEMP_BLOCK'
        ? `為保護網站與正常用戶，先對明確惡意來源 ${ip} 執行短期暫封；0 號節點隨時可在後台一鍵解封（回滾）。`
        : hybridAction === 'QUEUE_FOR_NODE0'
          ? `此事件存在誤報可能，依混合模式交由 0 號節點檢視後決定暫封或忽略。`
          : '一般正常請求，不干擾使用者體驗。',
    environment: hybridAction === 'AUTO_TEMP_BLOCK'
      ? `已於應用層暫封名單標記 ${ip}（不直接改動底層 iptables，避免誤鎖伺服器），並寫入 SHA-256 防竄改審計日誌。`
      : '僅記錄於本機審計與報表資料夾，無未授權系統改動。'
  }

  // Determine whether this event indicates an ACTUAL / SUSPECTED SUCCESSFUL BREACH
  // (Red Alert only fires on suspected breach; ordinary blocked 403/404 scans are handled silently via auto-ban + auto-vpatch!)
  let breachSuspected = false
  let breachReasonZh = ''
  if (!isAllowlisted) {
    if (Boolean(event.breachSuspected)) {
      breachSuspected = true
      breachReasonZh = String(event.breachReasonZh || '事件明確標記為疑似成功入侵跡象。')
    } else if (isSshAcceptedLogin) {
      breachSuspected = true
      breachReasonZh = `非白名單來源 ${ip} 成功通過 SSH 驗證登入伺服器！`
    } else if (
      severity === 'CRITICAL' &&
      hasClearMalicious &&
      httpStatus !== null &&
      (httpStatus === 200 || httpStatus === 201 || httpStatus === 206)
    ) {
      breachSuspected = true
      breachReasonZh = `高危入侵載荷（${matchedRules[0]?.category || path}）竟然獲得伺服器 HTTP ${httpStatus} 回應，疑似已被成功滲透！`
    }
  }

  return {
    ip,
    method,
    path,
    userAgent,
    payload: payload.slice(0, 600),
    source,
    isTest,
    isAllowlisted,
    httpStatus,
    breachSuspected,
    breachReasonZh,
    rateCount: rate.count,
    rateExceeded: rate.exceeded,
    matchedCves: dynamicCveMatches.map((c) => ({
      cveId: c.cveId,
      ecosystem: c.ecosystem,
      severity: c.severity,
      remediationZh: c.remediationZh
    })),
    matchedRules: matchedRules.map((r) => ({
      id: r.id,
      category: r.category,
      severity: r.severity,
      confidence: r.confidence,
      remediationZh: r.remediationZh
    })),
    severity,
    decision,
    hybridAction,
    reasonZh,
    triTransparent,
    needsAiAnalysis: matchedRules.length > 0 || rate.exceeded
  }
}
