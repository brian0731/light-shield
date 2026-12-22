import crypto from 'node:crypto'
import { getGeoCache, getShieldStore } from '../utils/getStore'
import { getShieldConfig } from '../utils/runtimeConfig'
import { analyzeWithDify } from '../utils/difyClient.mjs'
import {
  listVulnerabilityIntel,
  persistApprovalToDb,
  persistAuditToDb,
  persistBlockToDb,
  persistSecurityEventToDb,
  recordCveHits
} from '../utils/prismaDb'
import { evaluateLayer1, parseAllowlist } from '../utils/shieldCore.mjs'

export default defineEventHandler(async (event) => {
  const body = await readBody(event)
  const config = getShieldConfig(event)
  const store = getShieldStore()
  const geoCache = getGeoCache()

  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const activeIntel = (await listVulnerabilityIntel('ALL')).filter((i: any) => i.enabled)
  const evaluation = evaluateLayer1(
    {
      ip: body?.ip || '203.0.113.45',
      method: body?.method || 'GET',
      path: body?.path || '/',
      userAgent: body?.userAgent || '',
      payload: body?.payload || '',
      source: body?.source || 'nginx-or-api',
      isTest: Boolean(body?.isTest)
    },
    { allowlist, dynamicIntel: activeIntel }
  )

  // Layer 2: Only invoke Dify AI when Layer 1 or DB CVE rule flags anomaly (saves tokens!)
  const aiAnalysis = evaluation.needsAiAnalysis
    ? await analyzeWithDify(evaluation, {
        difyApiUrl: config.difyApiUrl,
        difyApiKey: config.difyApiKey,
        difyMode: config.difyMode,
        activeCveContext: activeIntel
      })
    : {
        provider: 'skipped-clean-traffic',
        connected: Boolean(config.difyApiUrl && config.difyApiKey),
        noteZh: '正常流量已於第 1 層直接放行，未消耗 AI Token。',
        attackType: '一般流量',
        aiSummaryZh: '未命中威脅特徵，無需 AI 介入。',
        recommendedAction: 'ALLOW',
        remediationZh: ''
      }

  const timestamp = new Date().toISOString()
  const eventId = `evt_${crypto.randomBytes(5).toString('hex')}`
  const record = {
    id: eventId,
    timestamp,
    ...evaluation,
    aiAnalysis
  }
  store.recordEvent(record)

  let blockInfo = null
  let approvalItem = null
  let auditEntry = null

  const testPrefix = evaluation.isTest ? '[TEST] ' : ''

  if (evaluation.hybridAction === 'AUTO_TEMP_BLOCK') {
    const minutes = Number(config.tempBlockMinutes || 30)
    blockInfo = store.addTempBlock(
      evaluation.ip,
      `${testPrefix}${evaluation.reasonZh}`,
      minutes,
      evaluation.isTest ? 'shield-test-auto' : 'shield-layer1-auto',
      { isTest: evaluation.isTest }
    )
    store.syncNginxBlocklist({ allowlist })
    auditEntry = store.appendAudit({
      decision: 'DENY',
      risk: evaluation.severity,
      ruleId: evaluation.matchedRules[0]?.id || 'auto_block',
      tool: evaluation.isTest ? 'light-shield-test' : 'light-shield',
      action: `${testPrefix}${evaluation.method} ${evaluation.path} from ${evaluation.ip}`,
      outcome: `AUTO_TEMP_BLOCK_${blockInfo.durationMinutes}M`,
      node0Approved: null,
      note: `${testPrefix}${aiAnalysis.provider}`
    })
  } else if (evaluation.hybridAction === 'QUEUE_FOR_NODE0') {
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
    approvalItem
  }
})
