import { createError, getRouterParam } from 'h3'
import { getCircuitBreaker } from '../../../utils/circuitBreakerEngine.mjs'
import { getShieldStore } from '../../../utils/getStore'
import { deleteVirtualPatchRule, persistAuditToDb } from '../../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const ruleKey = decodeURIComponent(getRouterParam(event, 'ruleKey') || '')
  if (!ruleKey) {
    throw createError({ statusCode: 400, statusMessage: 'Missing ruleKey' })
  }

  const res = await deleteVirtualPatchRule(ruleKey)
  if (!res) {
    throw createError({ statusCode: 404, statusMessage: 'Virtual patch rule not found' })
  }

  // Clear any circuit-breaker counters for this removed rule
  getCircuitBreaker().resetRule(ruleKey)

  const store = getShieldStore()
  const auditEntry = store.appendAudit({
    decision: 'ALLOW',
    risk: 'LOW',
    ruleId: 'node0_virtual_patch_deleted',
    tool: 'node0-virtual-patch',
    action: `Delete virtual patch ${res.item.cveId} (${ruleKey})`,
    outcome: 'VIRTUAL_PATCH_DELETED',
    node0Approved: true,
    note: `0 號節點刪除問題／冗餘虛擬補丁 ${res.item.cveId}，已同步更新全部 Nginx 分檔並清除熔斷紀錄`
  })
  await persistAuditToDb(auditEntry).catch(() => {})

  return { ok: true, deleted: res.item, nginxSync: res.nginxSync }
})
