import { getShieldStore } from '../../utils/getStore'
import { persistAuditToDb, rollbackAllVirtualPatches } from '../../utils/prismaDb'

export default defineEventHandler(async () => {
  const res = await rollbackAllVirtualPatches()
  const store = getShieldStore()
  const auditEntry = store.appendAudit({
    decision: 'ALLOW',
    risk: 'LOW',
    ruleId: 'node0_virtual_patch_rollback_all',
    tool: 'node0-virtual-patch',
    action: 'Emergency rollback all active virtual patches',
    outcome: 'ALL_VIRTUAL_PATCHES_DISABLED',
    node0Approved: true,
    note: '0 號節點緊急一鍵清空全部 Nginx 虛擬補丁'
  })
  await persistAuditToDb(auditEntry).catch(() => {})

  return { ok: true, ...res }
})
