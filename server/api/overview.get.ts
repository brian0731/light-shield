import { getGeoCache, getShieldStore } from '../utils/getStore'
import { getShieldConfig } from '../utils/runtimeConfig'
import { parseAllowlist } from '../utils/shieldCore.mjs'

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }

function buildMonitorTelemetry(
  events: any[],
  tempBlocksMap: Record<string, any>,
  geoMap: Record<string, any>,
  includeBlocksInMap = true
) {
  const now = new Date()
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

  let aiAnalyzedCount = 0
  let aiDifyCount = 0

  for (const ev of events) {
    const tsMs = Date.parse(ev.timestamp || '')
    const isTest = Boolean(ev.isTest)
    const isThreat = ev.hybridAction !== 'ALLOW'
    const sev = String(ev.severity || 'LOW').toUpperCase()
    if (sev in severityCounts) {
      severityCounts[sev as keyof typeof severityCounts]++
    }

    if (ev.aiAnalysis?.provider && ev.aiAnalysis.provider !== 'skipped-clean-traffic') {
      aiAnalyzedCount++
      if (String(ev.aiAnalysis.provider).startsWith('dify-') && ev.aiAnalysis.connected) {
        aiDifyCount++
      }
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
      if ((SEVERITY_RANK[sev] || 0) > (SEVERITY_RANK[categoryMap[cat].severity] || 0)) {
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
      if ((SEVERITY_RANK[sev] || 0) > (SEVERITY_RANK[entry.highestSeverity] || 0)) {
        entry.highestSeverity = sev
      }
    }
  }

  // Also include active manually/auto blocked PROD IPs on the Geo Threat Map even if they had no event log yet
  const mapSourceIps: Record<
    string,
    { ip: string; count: number; highestSeverity: string; isBlocked: boolean; permanent: boolean }
  > = {}

  for (const item of Object.values(ipMap)) {
    const blk = tempBlocksMap[item.ip] || null
    mapSourceIps[item.ip] = {
      ip: item.ip,
      count: item.count,
      highestSeverity: item.highestSeverity,
      isBlocked: Boolean(blk),
      permanent: Boolean(blk?.permanent)
    }
  }

  if (includeBlocksInMap) {
    for (const blk of Object.values(tempBlocksMap)) {
      if (blk.isTest) continue
      const ip = String(blk.ip || '')
      if (!ip) continue
      if (!mapSourceIps[ip]) {
        mapSourceIps[ip] = {
          ip,
          count: 1,
          highestSeverity: blk.permanent ? 'CRITICAL' : 'HIGH',
          isBlocked: true,
          permanent: Boolean(blk.permanent)
        }
      }
    }
  }

  // Aggregate GeoIP locations for Threat Map hotspots & Top Attack Regions
  const geoBuckets: Record<
    string,
    {
      id: string
      label: string
      city: string
      country: string
      countryCode: string
      lat: number
      lon: number
      count: number
      blockedCount: number
      highestSeverity: string
      ips: string[]
      isp: string
    }
  > = {}

  const regionSummaryMap: Record<
    string,
    { label: string; countryCode: string; count: number; highestSeverity: string; ips: string[] }
  > = {}

  for (const src of Object.values(mapSourceIps)) {
    const geo = geoMap[src.ip]
    const label = geo?.label || '定位中'
    const cc = geo?.countryCode || '--'
    if (!regionSummaryMap[label]) {
      regionSummaryMap[label] = {
        label,
        countryCode: cc,
        count: 0,
        highestSeverity: src.highestSeverity,
        ips: []
      }
    }
    regionSummaryMap[label].count += src.count
    if (!regionSummaryMap[label].ips.includes(src.ip)) {
      regionSummaryMap[label].ips.push(src.ip)
    }
    if ((SEVERITY_RANK[src.highestSeverity] || 0) > (SEVERITY_RANK[regionSummaryMap[label].highestSeverity] || 0)) {
      regionSummaryMap[label].highestSeverity = src.highestSeverity
    }

    if (geo?.resolved && typeof geo.lat === 'number' && typeof geo.lon === 'number') {
      const bucketKey = `${geo.lat.toFixed(1)},${geo.lon.toFixed(1)}`
      if (!geoBuckets[bucketKey]) {
        geoBuckets[bucketKey] = {
          id: bucketKey,
          label: geo.label,
          city: geo.city || '',
          country: geo.country || '',
          countryCode: geo.countryCode || '',
          lat: geo.lat,
          lon: geo.lon,
          count: 0,
          blockedCount: 0,
          highestSeverity: src.highestSeverity,
          ips: [],
          isp: geo.isp || ''
        }
      }
      const gb = geoBuckets[bucketKey]
      gb.count += src.count
      if (src.isBlocked) gb.blockedCount++
      if (!gb.ips.includes(src.ip)) gb.ips.push(src.ip)
      if ((SEVERITY_RANK[src.highestSeverity] || 0) > (SEVERITY_RANK[gb.highestSeverity] || 0)) {
        gb.highestSeverity = src.highestSeverity
      }
    }
  }

  const mapPoints = Object.values(geoBuckets)
    .sort((a, b) => b.count - a.count)
    .slice(0, 24)

  const maxRegionCount = Math.max(1, ...Object.values(regionSummaryMap).map((r) => r.count))
  const topLocations = Object.values(regionSummaryMap)
    .sort((a, b) => b.count - a.count)
    .slice(0, 6)
    .map((r) => ({
      ...r,
      barPct: Math.max(6, Math.round((r.count / maxRegionCount) * 100))
    }))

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
    .slice(0, 12)
    .map((item) => {
      const blk = tempBlocksMap[item.ip] || null
      const geo = geoMap[item.ip] || null
      return {
        ...item,
        geoLabel: geo?.label || '定位中',
        isp: geo?.isp || '',
        isBlocked: Boolean(blk),
        permanent: Boolean(blk?.permanent),
        expiresAt: blk?.expiresAt || null,
        expiresAtMs: blk?.expiresAtMs || null
      }
    })

  const liveFeed = events
    .slice(-25)
    .reverse()
    .map((ev) => {
      const blk = tempBlocksMap[ev.ip] || null
      const geo = geoMap[ev.ip] || null
      return {
        id: ev.id,
        timestamp: ev.timestamp,
        ip: ev.ip,
        method: ev.method,
        path: ev.path,
        payload: ev.payload || '',
        source: ev.source,
        isTest: Boolean(ev.isTest),
        severity: ev.severity,
        decision: ev.decision,
        hybridAction: ev.hybridAction,
        category: ev.matchedRules?.[0]?.category || ev.aiAnalysis?.attackType || '一般流量',
        reasonZh: ev.reasonZh,
        geoLabel: geo?.label || '',
        isp: geo?.isp || '',
        isBlocked: Boolean(blk),
        permanent: Boolean(blk?.permanent),
        aiAnalysis: ev.aiAnalysis || null,
        triTransparent: ev.triTransparent || null
      }
    })

  const peakHourCount = Math.max(0, ...buckets.map((b) => b.blocked + b.queued))

  return {
    totalThreats,
    peakHourCount,
    aiAnalyzedCount,
    aiDifyCount,
    severityCounts,
    timeline: buckets,
    categories,
    topAttackers,
    liveFeed,
    threatMap: {
      serverNode: {
        label: 'Hong Kong Origin Node',
        lat: 22.3193,
        lon: 114.1694
      },
      points: mapPoints,
      topLocations
    }
  }
}

export default defineEventHandler(async (event) => {
  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const store = getShieldStore()
  const geoCache = getGeoCache()
  const state = store.pruneExpiredBlocks()
  const nginxSync = store.syncNginxBlocklist({ allowlist })
  const auditIntegrity = store.verifyAuditLog()
  const recentAudit = store.readAuditLog(40).reverse()
  const reportDates = store.listReportDates()

  const events = state.events
  const prodEvents = events.filter((e: any) => !e.isTest)
  const activeBlockList = Object.values(state.tempBlocks)
  const permanentBlocksCount = activeBlockList.filter((b: any) => Boolean(b.permanent)).length

  // Collect candidate IPs for cached GeoIP resolution (prioritize active blocks & recent threat events)
  const candidateIps: string[] = []
  for (const blk of activeBlockList) {
    if (blk?.ip && !blk.isTest) candidateIps.push(String(blk.ip))
  }
  for (const ev of events.slice(-60).reverse()) {
    if (ev?.ip) candidateIps.push(String(ev.ip))
  }

  const geoMap = await geoCache.lookupMany(candidateIps, { maxLiveLookups: 6, timeoutMs: 2000 })

  const difyConfigured = Boolean(config.difyApiUrl && config.difyApiKey)
  const hasExternalAdminAllowlist = allowlist.some((ip) => ip !== '127.0.0.1' && ip !== '::1')
  const pendingCritical = state.approvals.filter(
    (a: any) => a.status === 'PENDING' && a.severity === 'CRITICAL'
  ).length

  let complianceScore = 0
  if (auditIntegrity.valid) complianceScore += 30
  if (config.dashboardAllowlistOnly) complianceScore += 25
  if (difyConfigured) complianceScore += 20
  if (hasExternalAdminAllowlist) complianceScore += 15
  if (pendingCritical === 0) complianceScore += 10

  const enrichedTempBlocks = activeBlockList.map((blk: any) => {
    const geo = geoMap[blk.ip] || null
    return {
      ...blk,
      geoLabel: geo?.label || '',
      isp: geo?.isp || ''
    }
  })

  return {
    dify: {
      configured: difyConfigured,
      mode: config.difyMode || 'workflow'
    },
    googleMaps: {
      configured: Boolean(config.googleMapsApiKey),
      apiKey: config.googleMapsApiKey || ''
    },
    allowlist,
    clientIp: event.context.shieldClientIp || '',
    dashboardAllowlistOnly: config.dashboardAllowlistOnly,
    defaultTempBlockMinutes: config.tempBlockMinutes,
    nginxSync,
    complianceScore,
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
    tempBlocks: enrichedTempBlocks,
    blockHistory: (state.blockHistory || []).slice().reverse().slice(0, 20),
    approvals: state.approvals.slice().reverse(),
    recentEvents: events.slice(-25).reverse(),
    recentAudit,
    reportDates,
    monitor: {
      prod: buildMonitorTelemetry(prodEvents, state.tempBlocks, geoMap, true),
      all: buildMonitorTelemetry(events, state.tempBlocks, geoMap, true)
    }
  }
})
