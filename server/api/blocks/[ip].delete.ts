import { createError, getRouterParam } from 'h3'
import { getShieldStore } from '../../utils/getStore'
import { getShieldConfig } from '../../utils/runtimeConfig'
import { parseAllowlist } from '../../utils/shieldCore.mjs'

export default defineEventHandler((event) => {
  const ip = decodeURIComponent(getRouterParam(event, 'ip') || '')
  if (!ip) {
    throw createError({ statusCode: 400, statusMessage: 'Missing IP parameter' })
  }

  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const store = getShieldStore()
  const removed = store.removeTempBlock(ip)
  const nginxSync = store.syncNginxBlocklist({ allowlist })
  store.appendAudit({
    decision: 'ALLOW',
    risk: 'LOW',
    ruleId: 'node0_manual_unblock',
    tool: 'node0-dashboard',
    action: `Manual unblock ${ip}`,
    outcome: removed ? 'UNBLOCKED_BY_NODE0' : 'NOT_IN_BLOCKLIST',
    node0Approved: true,
    note: '一步安，步步安：0 號節點手動回滾解封'
  })

  return { ip, removed, nginxSync }
})
