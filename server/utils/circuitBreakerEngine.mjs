/**
 * Light Shield · Phase 3: Thermodynamic False-Positive Circuit Breaker
 *
 * Prevents an overly-broad newly activated virtual patch from accidentally blocking legitimate users:
 * - Tracks per-rule distinct blocked IPs and total traffic ratio in a 5-minute rolling window.
 * - When a guarded rule exceeds `maxDistinctIps` (default 25 distinct IPs in 5m) OR
 *   `maxTrafficRatio` (default 40% of >= 15 requests in 5m), signals automatic trip:
 *     1. Rule transitions ACTIVE -> TRIPPED (removed immediately from all 3 Nginx vpatch files)
 *     2. Tamper-evident SHA-256 audit entry recorded
 *     3. Prominent warning banner alerts Node 0 to review & tune before re-enabling
 */

const DEFAULT_WINDOW_MS = 5 * 60_000
const DEFAULT_MAX_DISTINCT_IPS = 25
const DEFAULT_MAX_TRAFFIC_RATIO = 0.4
const DEFAULT_MIN_SAMPLE_REQUESTS = 15
const DEFAULT_WATCH_HOURS = 24

export class CircuitBreakerTracker {
  constructor(options = {}) {
    this.windowMs = Number(options.windowMs || DEFAULT_WINDOW_MS)
    this.maxDistinctIps = Number(options.maxDistinctIps || DEFAULT_MAX_DISTINCT_IPS)
    this.maxTrafficRatio = Number(options.maxTrafficRatio || DEFAULT_MAX_TRAFFIC_RATIO)
    this.minSampleRequests = Number(options.minSampleRequests || DEFAULT_MIN_SAMPLE_REQUESTS)
    this.watchHours = Number(options.watchHours || DEFAULT_WATCH_HOURS)
    this.trafficTimestamps = []
    this.ruleHits = new Map() // ruleKey -> Array<{ ts, ip }>
  }

  configure(options = {}) {
    if (options.maxDistinctIps !== undefined && Number(options.maxDistinctIps) > 0) {
      this.maxDistinctIps = Number(options.maxDistinctIps)
    }
    if (options.maxTrafficRatio !== undefined && Number(options.maxTrafficRatio) > 0 && Number(options.maxTrafficRatio) <= 1) {
      this.maxTrafficRatio = Number(options.maxTrafficRatio)
    }
    if (options.watchHours !== undefined && Number(options.watchHours) > 0) {
      this.watchHours = Number(options.watchHours)
    }
  }

  clear() {
    this.trafficTimestamps = []
    this.ruleHits.clear()
  }

  resetRule(ruleKey) {
    if (ruleKey) this.ruleHits.delete(String(ruleKey))
  }

  _prune(nowMs) {
    const cutoff = nowMs - this.windowMs
    if (this.trafficTimestamps.length > 0) {
      this.trafficTimestamps = this.trafficTimestamps.filter((ts) => ts >= cutoff)
      if (this.trafficTimestamps.length > 10_000) {
        this.trafficTimestamps = this.trafficTimestamps.slice(-10_000)
      }
    }
    for (const [key, list] of this.ruleHits.entries()) {
      const kept = list.filter((h) => h.ts >= cutoff)
      if (kept.length === 0) this.ruleHits.delete(key)
      else this.ruleHits.set(key, kept.slice(-2000))
    }
  }

  recordTrafficSample(nowMs = Date.now()) {
    this._prune(nowMs)
    this.trafficTimestamps.push(nowMs)
    return this.trafficTimestamps.length
  }

  isWithinWatchWindow(approvedAt, nowMs = Date.now()) {
    if (!approvedAt) return true
    const approvedMs = Date.parse(String(approvedAt))
    if (!Number.isFinite(approvedMs)) return true
    return nowMs - approvedMs <= this.watchHours * 3_600_000
  }

  recordRuleHit({
    ruleKey,
    cveId = '',
    ip = '0.0.0.0',
    approvedAt = null,
    ignoreWatchAge = false,
    nowMs = Date.now()
  } = {}) {
    const key = String(ruleKey || '').trim()
    if (!key) {
      return { shouldTrip: false, distinctIps5m: 0, hits5m: 0, trafficRatio5m: 0, tripReasonZh: '' }
    }

    this._prune(nowMs)
    const list = this.ruleHits.get(key) || []
    list.push({ ts: nowMs, ip: String(ip || '0.0.0.0').trim() })
    this.ruleHits.set(key, list)

    const distinctSet = new Set(list.map((h) => h.ip))
    const distinctIps5m = distinctSet.size
    const hits5m = list.length
    const totalTraffic5m = Math.max(this.trafficTimestamps.length, hits5m)
    const trafficRatio5m = totalTraffic5m > 0 ? Number((hits5m / totalTraffic5m).toFixed(3)) : 0
    const withinWatchWindow = ignoreWatchAge ? true : this.isWithinWatchWindow(approvedAt, nowMs)

    let shouldTrip = false
    let tripReasonZh = ''

    if (withinWatchWindow) {
      if (distinctIps5m > this.maxDistinctIps) {
        shouldTrip = true
        tripReasonZh = `5 分鐘內規則 ${cveId || key} 攔截達 ${distinctIps5m} 個不同來源 IP（超過安全閥上限 ${this.maxDistinctIps}），疑似過寬誤殺正常用戶，已自動熔斷為 TRIPPED 並移出 Nginx！`
      } else if (
        totalTraffic5m >= this.minSampleRequests &&
        distinctIps5m >= 5 &&
        trafficRatio5m > this.maxTrafficRatio
      ) {
        shouldTrip = true
        tripReasonZh = `5 分鐘內規則 ${cveId || key} 攔截佔總檢核流量 ${Math.round(trafficRatio5m * 100)}%（${hits5m}/${totalTraffic5m}，涉及 ${distinctIps5m} 個 IP，超過 ${Math.round(this.maxTrafficRatio * 100)}% 安全閥），已自動熔斷為 TRIPPED 並移出 Nginx！`
      }
    }

    return {
      ruleKey: key,
      cveId,
      withinWatchWindow,
      distinctIps5m,
      hits5m,
      totalTraffic5m,
      trafficRatio5m,
      shouldTrip,
      tripReasonZh
    }
  }

  getSnapshot(nowMs = Date.now()) {
    this._prune(nowMs)
    const totalTraffic5m = this.trafficTimestamps.length
    const rules = {}
    for (const [key, list] of this.ruleHits.entries()) {
      const distinctIps5m = new Set(list.map((h) => h.ip)).size
      const hits5m = list.length
      const denom = Math.max(totalTraffic5m, hits5m)
      rules[key] = {
        distinctIps5m,
        hits5m,
        trafficRatio5m: denom > 0 ? Number((hits5m / denom).toFixed(3)) : 0
      }
    }
    return {
      windowMinutes: Math.round(this.windowMs / 60_000),
      totalTraffic5m,
      thresholds: {
        maxDistinctIps: this.maxDistinctIps,
        maxTrafficRatioPct: Math.round(this.maxTrafficRatio * 100),
        watchHours: this.watchHours,
        minSampleRequests: this.minSampleRequests
      },
      rules
    }
  }
}

const globalCircuitBreaker = new CircuitBreakerTracker()

export function getCircuitBreaker() {
  return globalCircuitBreaker
}
