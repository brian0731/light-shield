import { getShieldStore } from '../utils/getStore'
import { getShieldConfig } from '../utils/runtimeConfig'
import { parseAllowlist } from '../utils/shieldCore.mjs'

function buildMonitorTelemetry(events: any[], tempBlocksMap: Record<string, any>) {
  const now = new Date()
  // Align to top of current hour and create 24 hourly buckets (oldest -> newest)
  const currentHourMs = new Date(
    now.getFullYear(),
    now.getMonth(),
    now.getDate(),
    now.getHours(),
    0,
    0,
    0
  ).getTime()

  const buckets = Array.from({ length: 24 }, (_, idx) => {
    const slotMs = currentHourMs - (23 - idx) * 3_600_000
    const d = new Date(slotMs)
    const hh = String(d.getHours()).padStart(2, '0')
    return {
      slotMs,
      label: `${hh}:00`,
      total: 0,
      blocked: 0,
      queued: 0,
      allowed: 0,
      prodAttacks: 0,
      testAttacks: 0
    }
  })

  const oldestMs = buckets[0].slotMs
  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
  const categoryMap: Record<string, { category: string; count: number; severity: string }> = {}
  const ipMap: Record<
    string,
    {
      ip: string
      count: number
      blockedCount: number
      lastSeen: string
      latestPath: string
      latestCategory: string
      highestSeverity: string
      hasProd: boolean
      isTestOnly: boolean
    }
  > = {}

  const severityRank: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }

  for (const ev of events) {
    const tsMs = Date.parse(ev.timestamp || '')
    const isTest = Boolean(ev.isTest)
    const isThreat = ev.hybridAction !== 'ALLOW'
    const sev = String(ev.severity || 'LOW').toUpperCase()
    if (sev in severityCounts) {
      severityCounts[sev as keyof typeof severityCounts]++
    }

    if (Number.isFinite(tsMs) && tsMs >= oldestMs) {
      const idx = Math.min(23, Math.max(0, Math.floor((tsMs - oldestMs) / 3_600_000)))
      const b = buckets[idx]
      b.total++
      if (ev.hybridAction === 'AUTO_TEMP_BLOCK') b.blocked++
      else if (ev.hybridAction === 'QUEUE_FOR_NODE0') b.queued++
      else b.allowed++
      if (isThreat) {
        if (isTest) b.testAttacks++
        else b.prodAttacks++
      }
    }

    if (isThreat) {
      const cat = ev.matchedRules?.[0]?.category || ev.aiAnalysis?.attackType || '異常高頻 / 可疑行為'
      if (!categoryMap[cat]) {
        categoryMap[cat] = { category: cat, count: 0, severity: sev }
      }
      categoryMap[cat].count++
      if ((severityRank[sev] || 0) > (severityRank[categoryMap[cat].severity] || 0)) {
        categoryMap[cat].severity = sev
      }

      const ip = String(ev.ip || '0.0.0.0')
      if (!ipMap[ip]) {
        ipMap[ip] = {
          ip,
          count: 0,
          blockedCount: 0,
          lastSeen: ev.timestamp || '',
          latestPath: `${ev.method || 'GET'} ${ev.path || '/'}`,
          latestCategory: cat,
          highestSeverity: sev,
          hasProd: !isTest,
          isTestOnly: isTest
        }
      }
      const entry = ipMap[ip]
      entry.count++
      if (ev.hybridAction === 'AUTO_TEMP_BLOCK') entry.blockedCount++
      if (!isTest) {
        entry.hasProd = true
        entry.isTestOnly = false
      }
      if ((ev.timestamp || '') >= entry.lastSeen) {
        entry.lastSeen = ev.timestamp || ''
        entry.latestPath = `${ev.method || 'GET'} ${ev.path || '/'}`
        entry.latestCategory = cat
      }
      if ((severityRank[sev] || 0) > (severityRank[entry.highestSeverity] || 0)) {
        entry.highestSeverity = sev
      }
    }
  }

  const totalThreats = Object.values(categoryMap).reduce((sum, c) => sum + c.count, 0)
  const categories = Object.values(categoryMap)
    .sort((a, b) => b.count - a.count)
    .slice(0, 8)
    .map((c) => ({
      ...c,
      sharePct: totalThreats > 0 ? Math.round((c.count / totalThreats) * 100) : 0
    }))

  const topAttackers = Object.values(ipMap)
    .sort((a, b) => b.count - a.count || (b.lastSeen > a.lastSeen ? 1 : -1))
    .slice(0, 10)
    .map((item) => {
      const blk = tempBlocksMap[item.ip] || null
      return {
        ...item,
        isBlocked: Boolean(blk),
        permanent: Boolean(blk?.permanent),
        expiresAt: blk?.expiresAt || null,
        expiresAtMs: blk?.expiresAtMs || null
      }
    })

  const liveFeed = events
    .slice(-24)
    .reverse()
    .map((ev) => ({
      id: ev.id,
      timestamp: ev.timestamp,
      ip: ev.ip,
      method: ev.method,
      path: ev.path,
      source: ev.source,
      isTest: Boolean(ev.isTest),
      severity: ev.severity,
      decision: ev.decision,
      hybridAction: ev.hybridAction,
      category: ev.matchedRules?.[0]?.category || ev.aiAnalysis?.attackType || '一般流量',
      reasonZh: ev.reasonZh
    }))

  const peakHourCount = Math.max(0, ...buckets.map((b) => b.blocked + b.queued))

  return {
    totalThreats,
    peakHourCount,
    severityCounts,
    timeline: buckets,
    categories,
    topAttackers,
    liveFeed
  }
}

export default defineEventHandler((event) => {
  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const store = getShieldStore()
  const state = store.pruneExpiredBlocks()
  const nginxSync = store.syncNginxBlocklist({ allowlist })
  const auditIntegrity = store.verifyAuditLog()
  const recentAudit = store.readAuditLog(30).reverse()
  const reportDates = store.listReportDates()

  const events = state.events
  const prodEvents = events.filter((e: any) => !e.isTest)
  const activeBlockList = Object.values(state.tempBlocks)
  const permanentBlocksCount = activeBlockList.filter((b: any) => Boolean(b.permanent)).length

  return {
    dify: {
      configured: Boolean(config.difyApiUrl && config.difyApiKey),
      mode: config.difyMode || 'workflow'
    },
    allowlist,
    clientIp: event.context.shieldClientIp || '',
    dashboardAllowlistOnly: config.dashboardAllowlistOnly,
    defaultTempBlockMinutes: config.tempBlockMinutes,
    nginxSync,
    stats: {
      totalEvents: events.length,
      prodEvents: prodEvents.length,
      autoBlocked: events.filter((e: any) => e.hybridAction === 'AUTO_TEMP_BLOCK').length,
      queuedNode0: events.filter((e: any) => e.hybridAction === 'QUEUE_FOR_NODE0').length,
      allowed: events.filter((e: any) => e.hybridAction === 'ALLOW').length,
      activeBlocks: activeBlockList.length,
      permanentBlocks: permanentBlocksCount,
      timedBlocks: activeBlockList.length - permanentBlocksCount,
      pendingApprovals: state.approvals.filter((a: any) => a.status === 'PENDING').length
    },
    auditIntegrity,
    tempBlocks: activeBlockList,
    blockHistory: (state.blockHistory || []).slice().reverse().slice(0, 20),
    approvals: state.approvals.slice().reverse(),
    recentEvents: events.slice(-25).reverse(),
    recentAudit,
    reportDates,
    monitor: {
      prod: buildMonitorTelemetry(prodEvents, state.tempBlocks),
      all: buildMonitorTelemetry(events, state.tempBlocks)
    }
  }
})
