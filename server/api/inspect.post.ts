import crypto from 'node:crypto'
import { getGeoCache, getShieldStore } from '../utils/getStore'
import { getShieldConfig } from '../utils/runtimeConfig'
import { analyzeWithDify, buildLocalSkippedAnalysis, decideAiInvocation } from '../utils/difyClient.mjs'
import {
  getIpOffenderHistory,
  listActiveDefenseIntel,
  listVirtualPatches,
  persistApprovalToDb,
  persistAuditToDb,
  persistBlockToDb,
  persistSecurityEventToDb,
  recordCveHits,
  setVirtualPatchStatus,
  upsertVirtualPatchRule
} from '../utils/prismaDb'
import { getCircuitBreaker } from '../utils/circuitBreakerEngine.mjs'
import { evaluateManifold5D } from '../utils/manifold5dEngine.mjs'
import { evaluateLayer1, parseAllowlist } from '../utils/shieldCore.mjs'
import {
  evaluateVirtualPatchesOnRequest,
  matchVirtualPatchForIntrusion
} from '../utils/virtualPatchEngine.mjs'

export default defineEventHandler(async (event) => {
  const body = await readBody(event)
  const config = getShieldConfig(event)
  const store = getShieldStore()
  const geoCache = getGeoCache()

  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const targetIp = String(body?.ip || '203.0.113.45').trim()
  const [activeIntel, offenderHistory] = await Promise.all([
    listActiveDefenseIntel(),
    getIpOffenderHistory(targetIp, store)
  ])
  const evaluation = evaluateLayer1(
    {
      ip: targetIp,
      method: body?.method || 'GET',
      path: body?.path || '/',
      userAgent: body?.userAgent || '',
      payload: body?.payload || '',
      httpStatus: body?.httpStatus,
      breachSuspected: Boolean(body?.breachSuspected),
      breachReasonZh: body?.breachReasonZh || '',
      source: body?.source || 'nginx-or-api',
      isTest: Boolean(body?.isTest)
    },
    { allowlist, dynamicIntel: activeIntel }
  )

  // Phase 2: Orthogonal 5D Behavior Scoring Engine (D1-D5, 0-100)
  const manifold5d = evaluateManifold5D(
    {
      ip: evaluation.ip,
      method: evaluation.method,
      path: evaluation.path,
      userAgent: evaluation.userAgent,
      payload: evaluation.payload,
      httpStatus: evaluation.httpStatus
    },
    { offenderHistory }
  )

  // Fuse Phase 2 5D manifold escalation cleanly with Layer 1 while strictly protecting admin allowlist
  if (manifold5d.tier === 'CRITICAL_MANIFOLD') {
    evaluation.matchedRules.unshift({
      id: 'manifold_5d_critical',
      category: `5D 高維正交異常（${manifold5d.totalScore}/100）`,
      severity: 'CRITICAL',
      confidence: 'CLEAR',
      remediationZh: '來源於多維行為空間突破 70 分臨界線（混淆／橫掃／節奏／跨生態系／累犯），建議封鎖並檢視 5D 雷達證據。'
    })
    evaluation.needsAiAnalysis = true
    if (evaluation.severity !== 'CRITICAL') evaluation.severity = 'CRITICAL'
    if (evaluation.hybridAction === 'ALLOW' || evaluation.hybridAction === 'QUEUE_FOR_NODE0') {
      if (!evaluation.isAllowlisted) {
        evaluation.decision = 'DENY'
        evaluation.hybridAction = 'AUTO_TEMP_BLOCK'
        evaluation.reasonZh = manifold5d.summaryZh
      } else {
        evaluation.decision = 'ASK'
        evaluation.hybridAction = 'QUEUE_FOR_NODE0'
        evaluation.reasonZh = `5D 高維總分 ${manifold5d.totalScore}/100，但來源位於 0 號節點白名單（防鎖死），改列待簽核。`
      }
    }
  } else if (manifold5d.tier === 'ELEVATED' && evaluation.hybridAction === 'ALLOW') {
    evaluation.matchedRules.unshift({
      id: 'manifold_5d_elevated',
      category: `5D 高維警戒（${manifold5d.totalScore}/100）`,
      severity: 'HIGH',
      confidence: 'SUSPICIOUS',
      remediationZh: '5D 行為評分進入 40–69 警戒區，已送 Dify AI 複判並排入 0 號節點簽核。'
    })
    evaluation.needsAiAnalysis = true
    if (evaluation.severity === 'LOW' || evaluation.severity === 'MEDIUM') evaluation.severity = 'HIGH'
    evaluation.decision = 'ASK'
    evaluation.hybridAction = 'QUEUE_FOR_NODE0'
    evaluation.reasonZh = manifold5d.summaryZh
  }

  // Layer 2 Local-First AI Cost Guard:
  // Only call paid Dify AI for genuinely uncertain grey-zone events (QUEUE_FOR_NODE0),
  // suspected breaches, or manual [TEST] runs; skip already-blocked IPs, clear Layer-1 auto-bans,
  // and reuse recent Dify analysis for the same IP within aiCooldownMinutes (default 60m).
  const currentState = store.pruneExpiredBlocks()
  const isAlreadyBlocked = Boolean(!evaluation.isTest && currentState.tempBlocks?.[evaluation.ip])
  const cooldownCutoffMs = Date.now() - Number(config.aiCooldownMinutes || 60) * 60_000

  let cachedAiForIp: any = null
  if (!evaluation.isTest && !isAlreadyBlocked) {
    const existingPending = (currentState.approvals || []).find(
      (a: any) =>
        a &&
        a.status === 'PENDING' &&
        !a.isTest &&
        String(a.ip || '').trim() === evaluation.ip &&
        a.aiAnalysis &&
        String(a.aiAnalysis.provider || '').startsWith('dify-')
    )
    if (existingPending?.aiAnalysis) {
      cachedAiForIp = existingPending.aiAnalysis
    } else {
      for (let i = (currentState.events || []).length - 1; i >= 0; i--) {
        const ev = currentState.events[i]
        if (!ev || ev.isTest || ev.ip !== evaluation.ip) continue
        const evTs = Date.parse(String(ev.timestamp || ''))
        if (Number.isFinite(evTs) && evTs < cooldownCutoffMs) break
        if (ev.aiAnalysis && String(ev.aiAnalysis.provider || '').startsWith('dify-') && ev.aiAnalysis.connected) {
          cachedAiForIp = ev.aiAnalysis
          break
        }
      }
    }
  }

  const aiGate = decideAiInvocation({
    evaluation,
    isAlreadyBlocked,
    cachedAiForIp,
    aiGreyZoneOnly: config.aiGreyZoneOnly
  })
  const difyConfigured = Boolean(config.difyApiUrl && config.difyApiKey)

  const aiAnalysis = aiGate.shouldCallDify
    ? await analyzeWithDify(evaluation, {
        difyApiUrl: config.difyApiUrl,
        difyApiKey: config.difyApiKey,
        difyMode: config.difyMode,
        activeCveContext: activeIntel
      })
    : buildLocalSkippedAnalysis(evaluation, aiGate, difyConfigured)

  const timestamp = new Date().toISOString()
  const eventId = `evt_${crypto.randomBytes(5).toString('hex')}`
  const record = {
    id: eventId,
    timestamp,
    ...evaluation,
    manifold5d,
    aiAnalysis
  }
  store.recordEvent(record)

  // Phase 3: Thermodynamic False-Positive Circuit Breaker (monitors ACTIVE virtual patches on real traffic)
  const circuitBreakerTripped: any[] = []
  if (!evaluation.isTest && config.cbEnabled) {
    try {
      const cb = getCircuitBreaker()
      cb.configure({
        maxDistinctIps: config.cbMaxDistinctIps,
        maxTrafficRatio: config.cbMaxTrafficRatio,
        watchHours: config.cbWatchHours
      })
      const nowMs = Date.now()
      cb.recordTrafficSample(nowMs)
      const allPatches = await listVirtualPatches()
      const activePatches = allPatches.filter((p: any) => p.status === 'ACTIVE')
      if (activePatches.length > 0) {
        const evalRes = evaluateVirtualPatchesOnRequest(
          {
            uri: evaluation.path,
            userAgent: evaluation.userAgent
          },
          activePatches
        )
        for (const hit of evalRes.matched) {
          const ruleObj = activePatches.find((p: any) => p.ruleKey === hit.ruleKey)
          const cbRes = cb.recordRuleHit({
            ruleKey: hit.ruleKey,
            cveId: hit.cveId,
            ip: evaluation.ip,
            approvedAt: ruleObj?.approvedAt || ruleObj?.updatedAt || null,
            nowMs
          })
          if (cbRes.shouldTrip) {
            const tripped = await setVirtualPatchStatus(hit.ruleKey, 'TRIPPED', 'circuit-breaker-auto')
            if (tripped) {
              circuitBreakerTripped.push({
                ruleKey: hit.ruleKey,
                cveId: hit.cveId,
                distinctIps5m: cbRes.distinctIps5m,
                hits5m: cbRes.hits5m,
                trafficRatio5m: cbRes.trafficRatio5m,
                reasonZh: cbRes.tripReasonZh
              })
              const cbAudit = store.appendAudit({
                decision: 'ASK',
                risk: 'HIGH',
                ruleId: 'circuit_breaker_tripped',
                tool: 'light-shield-circuit-breaker',
                action: `Trip virtual patch ${hit.cveId} (${hit.ruleKey}) -> REMOVED from Nginx`,
                outcome: 'VIRTUAL_PATCH_TRIPPED_ROLLBACK',
                node0Approved: null,
                note: cbRes.tripReasonZh
              })
              await persistAuditToDb(cbAudit).catch(() => {})
            }
          }
        }
      }
    } catch {
      // non-fatal
    }
  }

  let blockInfo = null
  let approvalItem = null
  let auditEntry = null
  let autoVirtualPatch: any = null

  const testPrefix = evaluation.isTest ? '[TEST] ' : ''

  if (evaluation.hybridAction === 'AUTO_TEMP_BLOCK') {
    const usePermanentAutoBan = !evaluation.isTest && config.autoPermanentBlockOnCritical
    const minutes = usePermanentAutoBan ? -1 : Number(config.tempBlockMinutes || 30)
    blockInfo = store.addTempBlock(
      evaluation.ip,
      `${testPrefix}${evaluation.reasonZh}`,
      minutes,
      evaluation.isTest
        ? 'shield-test-auto'
        : usePermanentAutoBan
          ? 'shield-auto-permanent'
          : 'shield-layer1-auto',
      { isTest: evaluation.isTest, permanent: usePermanentAutoBan }
    )
    store.syncNginxBlocklist({ allowlist })
    auditEntry = store.appendAudit({
      decision: 'DENY',
      risk: evaluation.severity,
      ruleId: evaluation.matchedRules[0]?.id || 'auto_block',
      tool: evaluation.isTest ? 'light-shield-test' : 'light-shield',
      action: `${testPrefix}${evaluation.method} ${evaluation.path} from ${evaluation.ip}`,
      outcome: usePermanentAutoBan
        ? 'AUTO_PERMANENT_BLOCK'
        : `AUTO_TEMP_BLOCK_${blockInfo.durationMinutes}M`,
      node0Approved: null,
      note: `${testPrefix}${aiAnalysis.provider}`
    })

    // Auto-install matching Nginx Virtual Patch Shield for real (non-TEST) malicious attacks
    if (!evaluation.isTest && config.autoActivateVirtualPatch) {
      try {
        const existingPatches = await listVirtualPatches()
        const match = matchVirtualPatchForIntrusion(
          {
            method: evaluation.method,
            path: evaluation.path,
            category: evaluation.matchedRules[0]?.category || '',
            cveId: evaluation.matchedCves?.[0]?.cveId || '',
            payload: evaluation.payload
          },
          existingPatches
        )
        if (match.supported && match.rule && match.ruleKey) {
          const already = existingPatches.find((p: any) => p.ruleKey === match.ruleKey)
          if (already && already.status === 'ACTIVE') {
            autoVirtualPatch = {
              ruleKey: match.ruleKey,
              cveId: match.cveId,
              title: match.title,
              action: 'ALREADY_ACTIVE'
            }
          } else {
            if (!already) {
              await upsertVirtualPatchRule({
                ...match.rule,
                status: 'DRAFT',
                aiProvider: 'shield-auto-defense'
              })
            }
            const activated = await setVirtualPatchStatus(match.ruleKey, 'ACTIVE', 'shield-auto-vpatch')
            if (activated) {
              autoVirtualPatch = {
                ruleKey: activated.item.ruleKey,
                cveId: activated.item.cveId,
                title: activated.item.title,
                action: 'AUTO_ACTIVATED',
                nginxCounts: activated.nginxSync?.counts || null
              }
              const vpAudit = store.appendAudit({
                decision: 'DENY',
                risk: evaluation.severity,
                ruleId: 'auto_virtual_patch_activated',
                tool: 'light-shield-auto-vpatch',
                action: `Auto-enable virtual patch ${activated.item.cveId} (${activated.item.nginxSnippet})`,
                outcome: 'AUTO_VIRTUAL_PATCH_ACTIVE',
                node0Approved: null,
                note: `因應 ${evaluation.ip} 攻擊自動裝上專屬虛擬補丁（隨時可一鍵停用回滾）`
              })
              await persistAuditToDb(vpAudit).catch(() => {})
            }
          }
        }
      } catch {
        // non-fatal: IP block still stands even if vpatch sync fails
      }
    }
    if (autoVirtualPatch) {
      ;(record as any).autoVirtualPatch = autoVirtualPatch
    }
  } else if (evaluation.hybridAction === 'QUEUE_FOR_NODE0' && !isAlreadyBlocked) {
    approvalItem = store.enqueueApproval({
      id: `apr_${crypto.randomBytes(5).toString('hex')}`,
      eventId,
      createdAt: timestamp,
      status: 'PENDING',
      isTest: evaluation.isTest,
      ip: evaluation.ip,
      method: evaluation.method,
      path: evaluation.path,
      payload: evaluation.payload,
      severity: evaluation.severity,
      reasonZh: `${testPrefix}${evaluation.reasonZh}`,
      triTransparent: evaluation.triTransparent,
      manifold5d,
      aiAnalysis
    })
    auditEntry = store.appendAudit({
      decision: 'ASK',
      risk: evaluation.severity,
      ruleId: evaluation.matchedRules[0]?.id || 'rate_anomaly',
      tool: evaluation.isTest ? 'light-shield-test' : 'light-shield',
      action: `${testPrefix}${evaluation.method} ${evaluation.path} from ${evaluation.ip}`,
      outcome: 'QUEUED_FOR_NODE0',
      node0Approved: null,
      note: `${testPrefix}${aiAnalysis.provider}`
    })
  } else {
    auditEntry = store.appendAudit({
      decision: 'ALLOW',
      risk: 'LOW',
      ruleId: 'clean_traffic',
      tool: evaluation.isTest ? 'light-shield-test' : 'light-shield',
      action: `${testPrefix}${evaluation.method} ${evaluation.path} from ${evaluation.ip}`,
      outcome: 'ALLOWED',
      node0Approved: null,
      note: `${testPrefix}Layer-1 clean pass`
    })
  }

  // Persist to MySQL via Prisma (non-fatal if DATABASE_URL is unset or temporarily offline)
  const cachedGeo = geoCache.getCached(evaluation.ip)
  const matchedCveIds = (evaluation.matchedCves || []).map((c: any) => c.cveId)
  await Promise.all([
    persistSecurityEventToDb(record, cachedGeo),
    blockInfo ? persistBlockToDb(blockInfo, cachedGeo?.label || '') : Promise.resolve(),
    approvalItem ? persistApprovalToDb(approvalItem) : Promise.resolve(),
    auditEntry ? persistAuditToDb(auditEntry) : Promise.resolve(),
    matchedCveIds.length > 0 ? recordCveHits(matchedCveIds) : Promise.resolve()
  ]).catch(() => {})

  return {
    record,
    blockInfo,
    approvalItem,
    autoVirtualPatch,
    circuitBreakerTripped
  }
})
