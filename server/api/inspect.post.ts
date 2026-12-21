import crypto from 'node:crypto'
import { getShieldStore } from '../utils/getStore'
import { getShieldConfig } from '../utils/runtimeConfig'
import { analyzeWithDify } from '../utils/difyClient.mjs'
import { evaluateLayer1, parseAllowlist } from '../utils/shieldCore.mjs'

export default defineEventHandler(async (event) => {
  const body = await readBody(event)
  const config = getShieldConfig(event)
  const store = getShieldStore()

  const allowlist = parseAllowlist(config.adminAllowlistIps)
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
    { allowlist }
  )

  // Layer 2: Only invoke Dify AI when Layer 1 flags anomaly/signature (saves tokens!)
  const aiAnalysis = evaluation.needsAiAnalysis
    ? await analyzeWithDify(evaluation, {
        difyApiUrl: config.difyApiUrl,
        difyApiKey: config.difyApiKey,
        difyMode: config.difyMode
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
    store.appendAudit({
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
    store.appendAudit({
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
    store.appendAudit({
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

  return {
    record,
    blockInfo,
    approvalItem
  }
})
