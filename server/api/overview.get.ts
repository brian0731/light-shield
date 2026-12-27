import { getCircuitBreaker } from '../utils/circuitBreakerEngine.mjs'
import { getEdgeWafStore, getGeoCache, getShieldStore } from '../utils/getStore'
import { getDatabaseStatus, getHostAssetProfile, listVirtualPatches, queryTimelineEventsFromDb } from '../utils/prismaDb'
import { getShieldConfig } from '../utils/runtimeConfig'
import { buildTimelineBuckets, parseAllowlist } from '../utils/shieldCore.mjs'

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }

function buildThreatMapSlice(
  sourceEvents: any[],
  tempBlocksMap: Record<string, any>,
  geoMap: Record<string, any>,
  includeBlocksInMap: boolean,
  windowMs: number,
  nowMs: number
) {
  const cutoffMs = windowMs > 0 ? nowMs - windowMs : 0
  const mapSourceIps: Record<
    string,
    {
      ip: string
      count: number
      highestSeverity: string
      isBlocked: boolean
      permanent: boolean
      inlineGeo: any
    }
  > = {}

  for (const ev of sourceEvents) {
    if (!ev || ev.hybridAction === 'ALLOW') continue
    const ts = Date.parse(String(ev.timestamp || ''))
    if (cutoffMs > 0 && (!Number.isFinite(ts) || ts < cutoffMs)) continue

    const ip = String(ev.ip || '').trim()
    if (!ip || ip === '0.0.0.0') continue
    const sev = String(ev.severity || 'LOW').toUpperCase()
    const blk = tempBlocksMap[ip] || null

    if (!mapSourceIps[ip]) {
      mapSourceIps[ip] = {
        ip,
        count: 0,
        highestSeverity: sev,
        isBlocked: Boolean(blk),
        permanent: Boolean(blk?.permanent),
        inlineGeo: null
      }
    }
    const entry = mapSourceIps[ip]
    entry.count++
    if ((SEVERITY_RANK[sev] || 0) > (SEVERITY_RANK[entry.highestSeverity] || 0)) {
      entry.highestSeverity = sev
    }
    if (!entry.inlineGeo && typeof ev.geoLat === 'number' && typeof ev.geoLon === 'number') {
      const label = [ev.geoCity, ev.geoCountry].filter(Boolean).join(', ') || ev.geoCountry || '定位中'
      entry.inlineGeo = {
        resolved: true,
        lat: ev.geoLat,
        lon: ev.geoLon,
        city: ev.geoCity || '',
        country: ev.geoCountry || '',
        countryCode: '',
        label,
        isp: ev.geoIsp || ''
      }
    }
  }

  if (includeBlocksInMap) {
    for (const blk of Object.values(tempBlocksMap)) {
      if (!blk || blk.isTest) continue
      const ip = String(blk.ip || '').trim()
      if (!ip) continue
      const blkTs = Date.parse(String(blk.blockedAt || blk.createdAt || blk.updatedAt || ''))
      if (cutoffMs > 0 && Number.isFinite(blkTs) && blkTs < cutoffMs) continue
      if (!mapSourceIps[ip]) {
        mapSourceIps[ip] = {
          ip,
          count: 1,
          highestSeverity: blk.permanent ? 'CRITICAL' : 'HIGH',
          isBlocked: true,
          permanent: Boolean(blk.permanent),
          inlineGeo: null
        }
      }
    }
  }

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
    const geo = geoMap[src.ip]?.resolved ? geoMap[src.ip] : src.inlineGeo || geoMap[src.ip]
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

  const points = Object.values(geoBuckets)
    .sort((a, b) => b.count - a.count)
    .slice(0, 24)

  const maxRegionCount = Math.max(1, ...Object.values(regionSummaryMap).map((r) => r.count))
  const topLocations = Object.values(regionSummaryMap)
    .sort((a, b) => b.count - a.count)
    .slice(0, 8)
    .map((r) => ({
      ...r,
      barPct: Math.max(6, Math.round((r.count / maxRegionCount) * 100))
    }))

  return { points, topLocations }
}

function buildMonitorTelemetry(
  events: any[],
  tempBlocksMap: Record<string, any>,
  geoMap: Record<string, any>,
  includeBlocksInMap = true,
  timelineSourceEvents?: any[]
) {
  const nowMs = Date.now()
  const tlEvents = Array.isArray(timelineSourceEvents) && timelineSourceEvents.length > 0 ? timelineSourceEvents : events
  const timelines = {
    '10m': buildTimelineBuckets(tlEvents, '10m', nowMs),
    '30m': buildTimelineBuckets(tlEvents, '30m', nowMs),
    '1h': buildTimelineBuckets(tlEvents, '1h', nowMs),
    '6h': buildTimelineBuckets(tlEvents, '6h', nowMs),
    '24h': buildTimelineBuckets(tlEvents, '24h', nowMs),
    '30d': buildTimelineBuckets(tlEvents, '30d', nowMs),
    '180d': buildTimelineBuckets(tlEvents, '180d', nowMs),
    '365d': buildTimelineBuckets(tlEvents, '365d', nowMs)
  }
  const buckets = timelines['24h']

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
      latestAiAnalysis: any
      aiCalls: number
      cachedCalls: number
      localCalls: number
    }
  > = {}

  let aiAnalyzedCount = 0
  let aiDifyCount = 0
  let aiCachedCount = 0
  let localHandledCount = 0

  for (const ev of events) {
    const isTest = Boolean(ev.isTest)
    const isThreat = ev.hybridAction !== 'ALLOW'
    const sev = String(ev.severity || 'LOW').toUpperCase()
    if (sev in severityCounts) {
      severityCounts[sev as keyof typeof severityCounts]++
    }

    const provider = String(ev.aiAnalysis?.provider || '')
    if (provider && provider !== 'skipped-clean-traffic') {
      aiAnalyzedCount++
      if ((provider === 'dify-workflow' || provider === 'dify-chat') && ev.aiAnalysis?.connected) {
        aiDifyCount++
      } else if (provider === 'dify-cached-reuse') {
        aiCachedCount++
      } else {
        localHandledCount++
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
          isTestOnly: isTest,
          latestAiAnalysis: ev.aiAnalysis || null,
          aiCalls: 0,
          cachedCalls: 0,
          localCalls: 0
        }
      }
      const entry = ipMap[ip]
      entry.count++
      if (ev.hybridAction === 'AUTO_TEMP_BLOCK') entry.blockedCount++
      if ((provider === 'dify-workflow' || provider === 'dify-chat') && ev.aiAnalysis?.connected) {
        entry.aiCalls++
      } else if (provider === 'dify-cached-reuse') {
        entry.cachedCalls++
      } else {
        entry.localCalls++
      }
      if (!isTest) {
        entry.hasProd = true
        entry.isTestOnly = false
      }
      if ((ev.timestamp || '') >= entry.lastSeen) {
        entry.lastSeen = ev.timestamp || ''
        entry.latestPath = `${ev.method || 'GET'} ${ev.path || '/'}`
        entry.latestCategory = cat
        if (ev.aiAnalysis) entry.latestAiAnalysis = ev.aiAnalysis
      }
      if ((SEVERITY_RANK[sev] || 0) > (SEVERITY_RANK[entry.highestSeverity] || 0)) {
        entry.highestSeverity = sev
      }
    }
  }

  const map1d = buildThreatMapSlice(tlEvents, tempBlocksMap, geoMap, includeBlocksInMap, 86_400_000, nowMs)
  const map7d = buildThreatMapSlice(tlEvents, tempBlocksMap, geoMap, includeBlocksInMap, 7 * 86_400_000, nowMs)
  const mapAll = buildThreatMapSlice(tlEvents, tempBlocksMap, geoMap, includeBlocksInMap, 0, nowMs)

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
        httpStatus: ev.httpStatus ?? null,
        breachSuspected: Boolean(ev.breachSuspected),
        breachReasonZh: ev.breachReasonZh || '',
        autoVirtualPatch: ev.autoVirtualPatch || null,
        manifold5d: ev.manifold5d || null,
        geoLabel: geo?.label || '',
        geoLat: geo?.resolved && typeof geo.lat === 'number' ? geo.lat : null,
        geoLon: geo?.resolved && typeof geo.lon === 'number' ? geo.lon : null,
        isp: geo?.isp || '',
        isBlocked: Boolean(blk),
        permanent: Boolean(blk?.permanent),
        aiAnalysis: ev.aiAnalysis || null,
        triTransparent: ev.triTransparent || null
      }
    })

  const peakHourCount = Math.max(0, ...buckets.map((b) => b.blocked + b.queued))

  // Phase 2: 5D Orthogonal Manifold Summary across visible events
  const scoredEvents = events.filter((e) => e?.manifold5d && typeof e.manifold5d.totalScore === 'number')
  let topManifoldEvent: any = null
  let sum5d = 0
  let critical5dCount = 0
  let elevated5dCount = 0
  for (const e of scoredEvents) {
    const sc = Number(e.manifold5d.totalScore || 0)
    sum5d += sc
    if (sc >= 70) critical5dCount++
    else if (sc >= 40) elevated5dCount++
    if (!topManifoldEvent || sc > Number(topManifoldEvent.manifold5d?.totalScore || 0)) {
      topManifoldEvent = e
    }
  }
  const manifoldSummary = {
    scoredCount: scoredEvents.length,
    avgScore: scoredEvents.length > 0 ? Math.round(sum5d / scoredEvents.length) : 0,
    peakScore: topManifoldEvent ? Number(topManifoldEvent.manifold5d?.totalScore || 0) : 0,
    criticalCount: critical5dCount,
    elevatedCount: elevated5dCount,
    spotlight: topManifoldEvent
      ? {
          id: topManifoldEvent.id,
          ip: topManifoldEvent.ip,
          path: topManifoldEvent.path,
          timestamp: topManifoldEvent.timestamp,
          category:
            topManifoldEvent.matchedRules?.[0]?.category ||
            topManifoldEvent.aiAnalysis?.attackType ||
            '5D 行為樣本',
          manifold5d: topManifoldEvent.manifold5d
        }
      : null
  }

  const aiSavedPct =
    aiAnalyzedCount > 0 ? Math.round(((aiAnalyzedCount - aiDifyCount) / aiAnalyzedCount) * 100) : 0

  return {
    totalThreats,
    peakHourCount,
    aiAnalyzedCount,
    aiDifyCount,
    aiCachedCount,
    localHandledCount,
    aiSavedPct,
    severityCounts,
    timeline: buckets,
    timelines,
    categories,
    topAttackers,
    liveFeed,
    manifoldSummary,
    threatMap: {
      serverNode: {
        label: 'Hong Kong Origin Node',
        lat: 22.3193,
        lon: 114.1694
      },
      points: map1d.points,
      topLocations: map1d.topLocations,
      windows: {
        '1d': map1d,
        '7d': map7d,
        all: mapAll
      }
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

  const [geoMap, database, virtualPatches, dbTimelineEvents, hostProfile] = await Promise.all([
    geoCache.lookupMany(candidateIps, { maxLiveLookups: 6, timeoutMs: 2000 }),
    getDatabaseStatus(),
    listVirtualPatches(),
    queryTimelineEventsFromDb(365),
    getHostAssetProfile()
  ])

  // Union 365-day MySQL SecurityEvent history + live in-memory events (deduped by event id)
  const mergedTimelineAll: any[] = []
  const seenTlIds = new Set<string>()
  for (const ev of dbTimelineEvents) {
    const key = ev.id || `${ev.timestamp}|${ev.hybridAction}|${ev.isTest}`
    if (!seenTlIds.has(key)) {
      seenTlIds.add(key)
      mergedTimelineAll.push(ev)
    }
  }
  for (const ev of events) {
    const key = String(ev.id || `${ev.timestamp}|${ev.hybridAction}|${Boolean(ev.isTest)}`)
    if (!seenTlIds.has(key)) {
      seenTlIds.add(key)
      mergedTimelineAll.push({
        id: key,
        timestamp: ev.timestamp,
        hybridAction: ev.hybridAction,
        isTest: Boolean(ev.isTest),
        ip: String(ev.ip || ''),
        severity: String(ev.severity || 'LOW').toUpperCase(),
        geoCountry: '',
        geoCity: '',
        geoLat: null,
        geoLon: null,
        geoIsp: ''
      })
    }
  }
  const mergedTimelineProd = mergedTimelineAll.filter((e) => !e.isTest)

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
    database,
    hostProfile,
    edgeWaf: (() => {
      const edgeStore = getEdgeWafStore()
      const safe = edgeStore.getSafePublicConfig(config)
      const st = edgeStore.readState()
      return {
        autoSyncOnBlock: safe.autoSyncOnBlock,
        edgeoneActive: Boolean(safe.edgeone.enabled && safe.edgeone.configured),
        cloudflareActive: Boolean(safe.cloudflare.enabled && safe.cloudflare.configured),
        syncedIpCount: Object.keys(st.syncedIps || {}).length
      }
    })(),
    virtualPatches: {
      total: virtualPatches.length,
      active: virtualPatches.filter((p: any) => p.status === 'ACTIVE').length,
      draft: virtualPatches.filter((p: any) => p.status === 'DRAFT').length,
      tripped: virtualPatches.filter((p: any) => p.status === 'TRIPPED').length,
      trippedRules: virtualPatches
        .filter((p: any) => p.status === 'TRIPPED')
        .map((p: any) => ({
          ruleKey: String(p.ruleKey || ''),
          cveId: String(p.cveId || ''),
          title: String(p.title || ''),
          updatedAt: p.updatedAt || null
        })),
      activeRuleKeys: virtualPatches
        .filter((p: any) => p.status === 'ACTIVE')
        .map((p: any) => String(p.ruleKey || ''))
    },
    circuitBreaker: {
      enabled: config.cbEnabled,
      ...getCircuitBreaker().getSnapshot()
    },
    allowlist,
    clientIp: event.context.shieldClientIp || '',
    dashboardAllowlistOnly: config.dashboardAllowlistOnly,
    defaultTempBlockMinutes: config.tempBlockMinutes,
    autoDefense: {
      autoPermanentBlockOnCritical: config.autoPermanentBlockOnCritical,
      autoActivateVirtualPatch: config.autoActivateVirtualPatch
    },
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
    approvals: (() => {
      const evById = new Map<string, any>()
      const best5dByIp = new Map<string, any>()
      for (const ev of events) {
        if (ev?.id) evById.set(String(ev.id), ev)
        if (ev?.ip && ev?.manifold5d && typeof ev.manifold5d.totalScore === 'number') {
          const ipKey = String(ev.ip).trim()
          const cur = best5dByIp.get(ipKey)
          if (!cur || Number(ev.manifold5d.totalScore) >= Number(cur.totalScore || 0)) {
            best5dByIp.set(ipKey, ev.manifold5d)
          }
        }
      }
      return state.approvals
        .slice()
        .reverse()
        .map((apr: any) => {
          if (apr?.manifold5d && typeof apr.manifold5d.totalScore === 'number') return apr
          const exactEv = apr?.eventId ? evById.get(String(apr.eventId)) : null
          const fallback5d = exactEv?.manifold5d || best5dByIp.get(String(apr?.ip || '').trim()) || null
          return fallback5d ? { ...apr, manifold5d: fallback5d } : apr
        })
    })(),
    recentEvents: events.slice(-25).reverse(),
    recentAudit,
    reportDates,
    monitor: {
      prod: buildMonitorTelemetry(prodEvents, state.tempBlocks, geoMap, true, mergedTimelineProd),
      all: buildMonitorTelemetry(events, state.tempBlocks, geoMap, true, mergedTimelineAll)
    }
  }
})
