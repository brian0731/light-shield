import { createError, getRouterParam } from 'h3'
import { syncUnblockIpFromEdges } from '../../utils/edgeWafEngine.mjs'
import { getEdgeWafStore, getShieldStore } from '../../utils/getStore'
import { persistAuditToDb, persistUnblockToDb } from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'
import { parseAllowlist } from '../../utils/shieldCore.mjs'

export default defineEventHandler(async (event) => {
  const ip = decodeURIComponent(getRouterParam(event, 'ip') || '')
  if (!ip) {
    throw createError({ statusCode: 400, statusMessage: 'Missing IP parameter' })
  }

  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const store = getShieldStore()
  const removed = store.removeTempBlock(ip)
  const nginxSync = store.syncNginxBlocklist({ allowlist })
  const auditEntry = store.appendAudit({
    decision: 'ALLOW',
    risk: 'LOW',
    ruleId: 'node0_manual_unblock',
    tool: 'node0-dashboard',
    action: `Manual unblock ${ip}`,
    outcome: removed ? 'UNBLOCKED_BY_NODE0' : 'NOT_IN_BLOCKLIST',
    node0Approved: true,
    note: '一步安，步步安：0 號節點手動回滾解封'
  })

  const edgeStore = getEdgeWafStore()
  const [edgeSync] = await Promise.all([
    syncUnblockIpFromEdges({ ip, envCfg: config, edgeStore }).catch(() => ({
      attempted: false,
      results: []
    })),
    persistUnblockToDb(ip, 'node0-human').catch(() => {}),
    persistAuditToDb(auditEntry).catch(() => {})
  ])

  return { ip, removed, nginxSync, edgeSync }
})
