/**
 * Light Shield · Phase 2: 5D Orthogonal Behavior Scoring Engine (Orthogonal 5D Manifold Defense)
 *
 * Computes a deterministic, auditable 0-100 threat score across 5 orthogonal behavioral axes
 * (each 0-20 points) to catch obfuscated variants, multi-ecosystem recon, robotic pacing,
 * and repeat offenders that bypass static keyword regexes:
 *   D1 (0-20): Obfuscation & Syntax Shannon Entropy
 *   D2 (0-20): Error & Path Topology (10-min rolling window)
 *   D3 (0-20): Temporal Burst & Robotic Cadence (60-sec rolling window)
 *   D4 (0-20): Cross-Ecosystem Probing (PHP / Node.js / MySQL / Secret-Sys)
 *   D5 (0-20): Persistent Repeat-Offender Memory (MySQL IpBlockRecord + 30d SecurityEvent)
 *
 * Hybrid Mode Action Thresholds:
 *   0-39  : CLEAN (pass, zero AI token waste)
 *   40-69 : ELEVATED (escalate to Dify AI + Node 0 review queue)
 *   70-100: CRITICAL_MANIFOLD (auto-block non-allowlisted IPs + audit evidence)
 */

const TEN_MIN_MS = 10 * 60_000
const ONE_MIN_MS = 60_000
const MAX_TRACKED_IPS = 2000

const ECOSYSTEM_PROBE_PATTERNS = {
  PHP: /(\.php\b|wp-admin|wp-login|phpmyadmin|vendor\/phpunit|_ignition|think\\app|allow_url_include|phar:\/\/)/i,
  NODEJS: /(__proto__|constructor\[prototype\]|x-middleware-subrequest|child_process|process\.mainmodule|\/_next\/|\/_nuxt\/|\/graphql\b)/i,
  MYSQL: /(union[\s+%20]+select|information_schema|load_file|into[\s+%20]+(out|dump)file|sleep\s*\(|benchmark\s*\(|extractvalue|updatexml|mysql\.user)/i,
  SECRET_SYS: /(\.env\b|\.git\b|\/etc\/passwd|169\.254\.169\.254|\/latest\/meta-data|backup\.sql|\.sql\.gz|\.bak\b|\.\.\/)/i
}

/**
 * Compute Shannon entropy (bits per character) for an input string.
 */
export function computeShannonEntropy(str = '') {
  const s = String(str || '')
  if (!s.length) return 0
  const freq = new Map()
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    freq.set(ch, (freq.get(ch) || 0) + 1)
  }
  let entropy = 0
  const len = s.length
  for (const count of freq.values()) {
    const p = count / len
    entropy -= p * Math.log2(p)
  }
  return Number(entropy.toFixed(3))
}

/**
 * D1 (0-20): Obfuscation & Syntax Shannon Entropy
 * Catches double URL encoding (%25xx), long Base64/Hex/Unicode escapes, null bytes, and high-entropy payloads.
 */
export function scoreD1ObfuscationEntropy({ path = '', payload = '', userAgent = '' } = {}) {
  const rawPath = String(path || '')
  const rawPayload = String(payload || '')
  // Exclude benign internal collector metadata like `nginx_status=404 file=site.log` from entropy calculation
  const cleanedPayload = rawPayload
    .replace(/\bnginx_status=\d{3}\b/gi, '')
    .replace(/\bfile=[^\s]+/gi, '')
    .trim()

  const combined = `${rawPath} ${cleanedPayload}`.trim()
  let score = 0
  const reasons = []

  // 1. Double / multi-layer URL encoding (%25xx)
  const doubleEncMatches = combined.match(/%25[0-9a-f]{2}/gi) || []
  if (doubleEncMatches.length >= 2) {
    score += 12
    reasons.push(`偵測到多層雙重 URL 編碼（%25xx ×${doubleEncMatches.length}）`)
  } else if (doubleEncMatches.length === 1) {
    score += 8
    reasons.push('偵測到雙重 URL 編碼（%25xx）')
  }

  // 2. Null-byte / Unicode / Hex escape obfuscation
  if (/(%00|\\x[0-9a-f]{2}|%u00[0-9a-f]{2}|\\u00[0-9a-f]{2})/i.test(combined)) {
    const escCount = (combined.match(/(%00|\\x[0-9a-f]{2}|%u00[0-9a-f]{2}|\\u00[0-9a-f]{2})/gi) || []).length
    score += escCount >= 3 ? 9 : 6
    reasons.push(`含 Hex / Unicode / Null 轉義混淆（×${escCount}）`)
  }

  // 3. Long Base64-like or dense encoded blob in query/payload (ignore standard JWT/UUID in harmless paths)
  const queryPart = rawPath.includes('?') ? rawPath.slice(rawPath.indexOf('?') + 1) : ''
  const inspectBlob = `${queryPart} ${cleanedPayload}`.trim()
  if (/(?:^|[=&\s:])[A-Za-z0-9+/_-]{44,}={0,2}(?:$|[&\s])/.test(inspectBlob)) {
    score += 7
    reasons.push('查詢或載荷夾帶異常長串 Base64/編碼區塊')
  }

  // 4. High Shannon Entropy on query/payload (>= 24 chars)
  const entropyTarget = inspectBlob.length >= 24 ? inspectBlob : rawPath.length >= 40 ? rawPath : ''
  const entropy = entropyTarget ? computeShannonEntropy(entropyTarget) : 0
  if (entropy >= 5.0 && entropyTarget.length >= 28) {
    score += 10
    reasons.push(`載荷香農熵極高（H=${entropy} > 5.0）`)
  } else if (entropy >= 4.6 && entropyTarget.length >= 24) {
    score += 6
    reasons.push(`載荷香農熵偏高（H=${entropy} > 4.6）`)
  }

  // 5. Dense percent-encoding ratio in URL (> 35% encoded chars)
  const pctCount = (rawPath.match(/%[0-9a-f]{2}/gi) || []).length
  if (pctCount >= 6 && (pctCount * 3) / Math.max(1, rawPath.length) > 0.35) {
    score += 6
    reasons.push(`URL 高度百分比編碼（${pctCount} 組 %xx）`)
  }

  // 6. Suspicious empty or scripted scanner UA combined with obfuscation
  if (score > 0 && /(sqlmap|nikto|nuclei|masscan|zgrab|gobuster|ffuf)/i.test(String(userAgent || ''))) {
    score += 4
    reasons.push('搭配自動化滲透掃描工具 User-Agent')
  }

  return {
    score: Math.min(20, score),
    entropy,
    evidenceZh: reasons.length > 0 ? reasons.join('；') : '未發現編碼混淆或異常語法熵'
  }
}

/**
 * In-memory rolling 10-minute behavioral tracker per IP (bounded to MAX_TRACKED_IPS).
 */
export class ManifoldBehaviorTracker {
  constructor() {
    this.byIp = new Map()
  }

  clear() {
    this.byIp.clear()
  }

  _getBucket(ip, nowMs) {
    if (!this.byIp.has(ip)) {
      if (this.byIp.size >= MAX_TRACKED_IPS) {
        // Evict oldest entry to keep memory strictly bounded
        const firstKey = this.byIp.keys().next().value
        if (firstKey !== undefined) this.byIp.delete(firstKey)
      }
      this.byIp.set(ip, { hits: [] })
    }
    const entry = this.byIp.get(ip)
    // Prune hits older than 10 minutes
    const cutoff = nowMs - TEN_MIN_MS
    entry.hits = entry.hits.filter((h) => h.ts >= cutoff)
    return entry
  }

  recordAndEvaluate(
    event = {},
    {
      offenderHistory = { priorBlocksCount: 0, priorThreats30d: 0 },
      nowMs = Date.now(),
      recordHit = true
    } = {}
  ) {
    const ip = String(event.ip || '0.0.0.0').trim()
    const reqPath = String(event.path || '/')
    const payload = String(event.payload || '')
    const userAgent = String(event.userAgent || '')

    const explicitStatus = Number(event.httpStatus)
    const statusMatch = payload.match(/\bnginx_status=(\d{3})\b/i)
    const httpStatus =
      Number.isFinite(explicitStatus) && explicitStatus >= 100
        ? explicitStatus
        : statusMatch
          ? Number(statusMatch[1])
          : null

    const inspectText = `${reqPath} ${payload}`
    const hitEcosystems = []
    for (const [eco, re] of Object.entries(ECOSYSTEM_PROBE_PATTERNS)) {
      if (re.test(inspectText)) hitEcosystems.push(eco)
    }

    const bucket = this._getBucket(ip, nowMs)
    const normalizedPath = reqPath.split('?')[0] || '/'
    const currentHit = {
      ts: nowMs,
      path: normalizedPath,
      status: httpStatus,
      ecosystems: hitEcosystems
    }

    const allHits = recordHit ? [...bucket.hits, currentHit] : [...bucket.hits, currentHit]
    if (recordHit) {
      bucket.hits.push(currentHit)
      if (bucket.hits.length > 160) {
        bucket.hits = bucket.hits.slice(-160)
      }
    }

    // --- D1: Obfuscation & Syntax Entropy (0-20) ---
    const d1 = scoreD1ObfuscationEntropy({ path: reqPath, payload, userAgent })

    // --- D2: Error & Path Topology (0-20) ---
    const distinctPaths = new Set(allHits.map((h) => h.path))
    const errorHits = allHits.filter((h) => h.status !== null && (h.status >= 400 || h.status === 444))
    const errorCount = errorHits.length
    const statusKnownCount = allHits.filter((h) => h.status !== null).length
    const errorRatio = statusKnownCount > 0 ? errorCount / statusKnownCount : 0

    let d2Score = 0
    const d2Reasons = []
    if (errorCount >= 6 && errorRatio >= 0.6) {
      d2Score += 14
      d2Reasons.push(`10 分鐘內觸發 ${errorCount} 次異常狀態碼（錯誤率 ${Math.round(errorRatio * 100)}%）`)
    } else if (errorCount >= 3 && errorRatio >= 0.5) {
      d2Score += 9
      d2Reasons.push(`10 分鐘內觸發 ${errorCount} 次 4xx/5xx 錯誤（錯誤率 ${Math.round(errorRatio * 100)}%）`)
    } else if (errorCount >= 1 && (httpStatus === 403 || httpStatus === 444 || httpStatus === 429)) {
      d2Score += 4
      d2Reasons.push(`來源觸發入口攔截狀態碼 HTTP ${httpStatus}`)
    }
    if (errorCount >= 2 && distinctPaths.size >= 5) {
      d2Score += 6
      d2Reasons.push(`橫向掃描 ${distinctPaths.size} 個不同路徑`)
    } else if (errorCount >= 1 && distinctPaths.size >= 3) {
      d2Score += 3
      d2Reasons.push(`多路徑探測（${distinctPaths.size} 個路徑）`)
    }
    const d2 = {
      score: Math.min(20, d2Score),
      distinctPaths: distinctPaths.size,
      errorCount,
      errorRatio: Number(errorRatio.toFixed(2)),
      evidenceZh: d2Reasons.length > 0 ? d2Reasons.join('；') : '錯誤拓樸正常（無異常掃描路徑群聚）'
    }

    // --- D3: Temporal Burst & Robotic Cadence (0-20) ---
    const recent60s = allHits.filter((h) => nowMs - h.ts <= ONE_MIN_MS)
    const burstCount = recent60s.length
    let d3Score = 0
    const d3Reasons = []

    if (burstCount >= 40) {
      d3Score += 16
      d3Reasons.push(`60 秒高頻脈衝 ${burstCount} 次`)
    } else if (burstCount >= 25) {
      d3Score += 12
      d3Reasons.push(`60 秒突發請求 ${burstCount} 次`)
    } else if (burstCount >= 12) {
      d3Score += 7
      d3Reasons.push(`60 秒請求偏高（${burstCount} 次）`)
    }

    // Check robotic fixed-interval cadence (low coefficient of variation across >= 6 intervals)
    let cadenceCv = null
    if (recent60s.length >= 6) {
      const intervals = []
      for (let i = 1; i < recent60s.length; i++) {
        intervals.push(Math.max(1, recent60s[i].ts - recent60s[i - 1].ts))
      }
      const mean = intervals.reduce((a, b) => a + b, 0) / intervals.length
      if (mean <= 4500) {
        const variance = intervals.reduce((acc, v) => acc + Math.pow(v - mean, 2), 0) / intervals.length
        cadenceCv = Number((Math.sqrt(variance) / mean).toFixed(3))
        if (cadenceCv < 0.18 && (errorCount > 0 || hitEcosystems.length > 0 || d1.score > 0 || burstCount >= 12)) {
          d3Score += 8
          d3Reasons.push(`機械式定頻節奏（變異係數 CV=${cadenceCv}）`)
        }
      }
    }
    const d3 = {
      score: Math.min(20, d3Score),
      burstCount60s: burstCount,
      cadenceCv,
      evidenceZh: d3Reasons.length > 0 ? d3Reasons.join('；') : `時序節奏平穩（60 秒內 ${burstCount} 次）`
    }

    // --- D4: Cross-Ecosystem Probing (0-20) ---
    const ecoSet = new Set()
    for (const h of allHits) {
      for (const e of h.ecosystems || []) ecoSet.add(e)
    }
    const probedEcosystems = Array.from(ecoSet)
    let d4Score = 0
    if (probedEcosystems.length >= 4) d4Score = 20
    else if (probedEcosystems.length === 3) d4Score = 17
    else if (probedEcosystems.length === 2) d4Score = 12
    else if (probedEcosystems.length === 1) d4Score = 5
    const d4 = {
      score: d4Score,
      probedEcosystems,
      evidenceZh:
        probedEcosystems.length >= 2
          ? `單一 IP 跨生態系橫向探測（${probedEcosystems.join(' + ')}）`
          : probedEcosystems.length === 1
            ? `觸碰單一生態系探測特徵（${probedEcosystems[0]}）`
            : '未觸碰跨生態系探測特徵'
    }

    // --- D5: Persistent Repeat-Offender Memory (0-20) ---
    const priorBlocksCount = Math.max(0, Number(offenderHistory?.priorBlocksCount || 0))
    const priorThreats30d = Math.max(0, Number(offenderHistory?.priorThreats30d || 0))
    let d5Score = 0
    const d5Reasons = []
    if (priorBlocksCount >= 2 || priorThreats30d >= 15) {
      d5Score = 20
      d5Reasons.push(`高危累犯（歷史封鎖 ${priorBlocksCount} 次 · 近 30 天威脅 ${priorThreats30d} 筆）`)
    } else if (priorBlocksCount === 1 || priorThreats30d >= 5) {
      d5Score = 10
      d5Reasons.push(`曾有前科紀錄（歷史封鎖 ${priorBlocksCount} 次 · 近 30 天威脅 ${priorThreats30d} 筆）`)
    } else if (priorThreats30d >= 2) {
      d5Score = 5
      d5Reasons.push(`近 30 天已有 ${priorThreats30d} 筆可疑紀錄`)
    }
    const d5 = {
      score: d5Score,
      priorBlocksCount,
      priorThreats30d,
      evidenceZh: d5Reasons.length > 0 ? d5Reasons.join('；') : '無歷史封鎖或累犯前科'
    }

    const totalScore = Math.min(100, d1.score + d2.score + d3.score + d4.score + d5.score)
    const tier =
      totalScore >= 70 ? 'CRITICAL_MANIFOLD' : totalScore >= 40 ? 'ELEVATED' : 'CLEAN'
    const recommendedAction =
      tier === 'CRITICAL_MANIFOLD'
        ? priorBlocksCount >= 1
          ? 'AUTO_PERMANENT_BLOCK'
          : 'AUTO_BLOCK'
        : tier === 'ELEVATED'
          ? 'QUEUE_FOR_NODE0'
          : 'ALLOW'

    const activeReasons = [
      d1.score > 0 ? `D1(${d1.score}): ${d1.evidenceZh}` : '',
      d2.score > 0 ? `D2(${d2.score}): ${d2.evidenceZh}` : '',
      d3.score > 0 ? `D3(${d3.score}): ${d3.evidenceZh}` : '',
      d4.score > 0 ? `D4(${d4.score}): ${d4.evidenceZh}` : '',
      d5.score > 0 ? `D5(${d5.score}): ${d5.evidenceZh}` : ''
    ].filter(Boolean)

    return {
      totalScore,
      tier,
      recommendedAction,
      dimensions: {
        d1: { key: 'D1', labelZh: '混淆與語法熵', max: 20, ...d1 },
        d2: { key: 'D2', labelZh: '錯誤與路徑拓樸', max: 20, ...d2 },
        d3: { key: 'D3', labelZh: '時序脈衝節奏', max: 20, ...d3 },
        d4: { key: 'D4', labelZh: '跨生態系探測', max: 20, ...d4 },
        d5: { key: 'D5', labelZh: 'MySQL 累犯記憶', max: 20, ...d5 }
      },
      evidenceZh: activeReasons,
      summaryZh:
        tier === 'CRITICAL_MANIFOLD'
          ? `5D 高維行為總分 ${totalScore}/100（突破 70 分臨界線）：${activeReasons.join(' ｜ ')}`
          : tier === 'ELEVATED'
            ? `5D 高維行為總分 ${totalScore}/100（40–69 警戒區，交由 AI 與 0 號節點複判）：${activeReasons.join(' ｜ ')}`
            : `5D 高維行為總分 ${totalScore}/100（正常流量區間，零 AI Token 消耗）`
    }
  }
}

const globalTracker = new ManifoldBehaviorTracker()

export function getManifoldTracker() {
  return globalTracker
}

export function evaluateManifold5D(event, options = {}) {
  const tracker = options.tracker || globalTracker
  return tracker.recordAndEvaluate(event, options)
}
