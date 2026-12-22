import { createError, getRouterParam } from 'h3'
import { getShieldStore } from '../../../utils/getStore'
import { persistAuditToDb, setVirtualPatchStatus } from '../../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const ruleKey = decodeURIComponent(getRouterParam(event, 'ruleKey') || '')
  if (!ruleKey) {
    throw createError({ statusCode: 400, statusMessage: 'Missing ruleKey' })
  }

  const res = await setVirtualPatchStatus(ruleKey, 'DISABLED')
  if (!res) {
    throw createError({ statusCode: 404, statusMessage: 'Virtual patch rule not found' })
  }

  const store = getShieldStore()
  const auditEntry = store.appendAudit({
    decision: 'ALLOW',
    risk: 'LOW',
    ruleId: 'node0_virtual_patch_disabled',
    tool: 'node0-virtual-patch',
    action: `Disable/rollback virtual patch ${res.item.cveId} (${ruleKey})`,
    outcome: 'VIRTUAL_PATCH_DISABLED',
    node0Approved: true,
    note: '一步安，步步安：0 號節點停用並回滾虛擬補丁'
  })
  await persistAuditToDb(auditEntry).catch(() => {})

  return { ok: true, ...res }
})
