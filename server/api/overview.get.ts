import { getShieldStore } from '../utils/getStore'
import { getShieldConfig } from '../utils/runtimeConfig'
import { parseAllowlist } from '../utils/shieldCore.mjs'

export default defineEventHandler((event) => {
  const config = getShieldConfig(event)
  const store = getShieldStore()
  const state = store.pruneExpiredBlocks()
  const auditIntegrity = store.verifyAuditLog()
  const recentAudit = store.readAuditLog(30).reverse()
  const reportDates = store.listReportDates()

  const events = state.events
  return {
    dify: {
      configured: Boolean(config.difyApiUrl && config.difyApiKey),
      mode: config.difyMode || 'workflow'
    },
    allowlist: parseAllowlist(config.adminAllowlistIps),
    defaultTempBlockMinutes: config.tempBlockMinutes,
    stats: {
      totalEvents: events.length,
      autoBlocked: events.filter((e: any) => e.hybridAction === 'AUTO_TEMP_BLOCK').length,
      queuedNode0: events.filter((e: any) => e.hybridAction === 'QUEUE_FOR_NODE0').length,
      allowed: events.filter((e: any) => e.hybridAction === 'ALLOW').length,
      activeBlocks: Object.keys(state.tempBlocks).length,
      pendingApprovals: state.approvals.filter((a: any) => a.status === 'PENDING').length
    },
    auditIntegrity,
    tempBlocks: Object.values(state.tempBlocks),
    blockHistory: (state.blockHistory || []).slice().reverse().slice(0, 20),
    approvals: state.approvals.slice().reverse(),
    recentEvents: events.slice(-25).reverse(),
    recentAudit,
    reportDates
  }
})
