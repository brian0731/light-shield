import { createError, getRouterParam } from 'h3'
import { syncBlockIpToEdges } from '../../utils/edgeWafEngine.mjs'
import { getEdgeWafStore, getGeoCache, getShieldStore } from '../../utils/getStore'
import { persistApprovalToDb, persistAuditToDb, persistBlockToDb } from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'
import { parseAllowlist } from '../../utils/shieldCore.mjs'

export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  const body = await readBody(event)
  const decision = String(body?.decision || '').toUpperCase()
  const note = String(body?.note || '')

  if (!id || !['APPROVE', 'DISMISS'].includes(decision)) {
    throw createError({ statusCode: 400, statusMessage: 'decision must be APPROVE or DISMISS' })
  }

  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const store = getShieldStore()
  const geoCache = getGeoCache()

  const resolution = decision === 'APPROVE' ? 'APPROVED' : 'DISMISSED'
  const resolved = store.resolveApproval(id, resolution, note, { resolveSameIp: true })
  if (!resolved) {
    throw createError({ statusCode: 404, statusMessage: 'Approval item not found' })
  }
  const resolvedSiblings = Array.isArray(resolved.resolvedSiblings) ? resolved.resolvedSiblings : []
  const resolvedCount = Math.max(1, Number(resolved.resolvedCount || 1))
  const item = resolved
  const mergedAuditSuffix = resolvedCount > 1 ? `（同 IP 合併一次簽核共 ${resolvedCount} 筆）` : ''

  let blockInfo = null
  let auditEntry = null
  if (decision === 'APPROVE') {
    if (allowlist.includes(item.ip)) {
      auditEntry = store.appendAudit({
        decision: 'ASK',
        risk: item.severity,
        ruleId: 'node0_allowlist_guard',
        tool: 'node0-dashboard',
        action: `Approve action on allowlisted IP ${item.ip}`,
        outcome: 'APPROVED_WITHOUT_BLOCK_ALLOWLIST',
        node0Approved: true,
        note: '白名單保護生效：已記錄處置但未封鎖管理員 IP'
      })
    } else {
      const isPermanent =
        Boolean(body?.permanent) ||
        String(body?.duration || '').toLowerCase() === 'permanent' ||
        Number(body?.minutes) === -1
      const requestedMinutes = isPermanent
        ? -1
        : Number(body?.minutes || config.tempBlockMinutes || 30)
      blockInfo = store.addTempBlock(
        item.ip,
        `0 號節點核准${isPermanent ? '永久' : '暫'}封：${item.reasonZh}`,
        requestedMinutes,
        'node0-human',
        { isTest: Boolean(item.isTest), permanent: isPermanent }
      )
      store.syncNginxBlocklist({ allowlist })
      if (!item.isTest) {
        const edgeStore = getEdgeWafStore()
        void syncBlockIpToEdges({
          ip: item.ip,
          reasonZh: `0 號節點核准封鎖：${item.reasonZh}`,
          allowlist,
          envCfg: config,
          edgeStore
        }).catch(() => {})
      }
      auditEntry = store.appendAudit({
        decision: 'DENY',
        risk: item.severity,
        ruleId: 'node0_approved_block',
        tool: 'node0-dashboard',
        action: isPermanent
          ? `Permanent-block ${item.ip}${mergedAuditSuffix}`
          : `Temp-block ${item.ip} for ${blockInfo.durationMinutes}m${mergedAuditSuffix}`,
        outcome: isPermanent ? 'PERMANENT_BLOCK_BY_NODE0' : 'BLOCKED_BY_NODE0',
        node0Approved: true,
        note: note || mergedAuditSuffix
      })
    }
  } else {
    auditEntry = store.appendAudit({
      decision: 'ALLOW',
      risk: item.severity,
      ruleId: 'node0_dismissed_fp',
      tool: 'node0-dashboard',
      action: `Dismiss alert ${item.id} (${item.ip})${mergedAuditSuffix}`,
      outcome: 'DISMISSED_FALSE_POSITIVE',
      node0Approved: false,
      note: note || mergedAuditSuffix
    })
  }

  const cachedGeo = geoCache.getCached(item.ip)
  await Promise.all([
    persistApprovalToDb(item),
    ...resolvedSiblings.map((sib: any) => persistApprovalToDb(sib)),
    blockInfo ? persistBlockToDb(blockInfo, cachedGeo?.label || '') : Promise.resolve(),
    auditEntry ? persistAuditToDb(auditEntry) : Promise.resolve()
  ]).catch(() => {})

  return { item, blockInfo, resolvedCount }
})
