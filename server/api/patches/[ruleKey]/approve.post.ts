import { createError, getRouterParam } from 'h3'
import { getCircuitBreaker } from '../../../utils/circuitBreakerEngine.mjs'
import { getShieldStore } from '../../../utils/getStore'
import { persistAuditToDb, setVirtualPatchStatus } from '../../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const ruleKey = decodeURIComponent(getRouterParam(event, 'ruleKey') || '')
  if (!ruleKey) {
    throw createError({ statusCode: 400, statusMessage: 'Missing ruleKey' })
  }

  const res = await setVirtualPatchStatus(ruleKey, 'ACTIVE', 'node0-human')
  if (!res) {
    throw createError({ statusCode: 404, statusMessage: 'Virtual patch rule not found' })
  }
  // Reset Phase 3 circuit breaker rolling counter on fresh Node 0 approval / re-enable
  getCircuitBreaker().resetRule(ruleKey)

  const store = getShieldStore()
  const auditEntry = store.appendAudit({
    decision: 'DENY',
    risk: res.item.severity || 'HIGH',
    ruleId: 'node0_virtual_patch_approved',
    tool: 'node0-virtual-patch',
    action: `Enable virtual patch ${res.item.cveId} (${res.item.nginxSnippet})`,
    outcome: 'VIRTUAL_PATCH_ACTIVE',
    node0Approved: true,
    note: 'Phase 1：0 號節點核准啟用 Nginx 入口虛擬補丁'
  })
  await persistAuditToDb(auditEntry).catch(() => {})

  return { ok: true, ...res }
})
