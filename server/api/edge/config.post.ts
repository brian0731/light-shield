import { getEdgeWafStore, getShieldStore } from '../../utils/getStore'
import { persistAuditToDb } from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'

export default defineEventHandler(async (event) => {
  const body = (await readBody(event).catch(() => ({}))) || {}
  const config = getShieldConfig(event)
  const edgeStore = getEdgeWafStore()
  const shieldStore = getShieldStore()

  edgeStore.saveStoredConfig({
    autoSyncOnBlock: body.autoSyncOnBlock,
    edgeone: body.edgeone,
    cloudflare: body.cloudflare
  })

  const safeConfig = edgeStore.getSafePublicConfig(config)
  const auditEntry = shieldStore.appendAudit({
    decision: 'ALLOW',
    risk: 'LOW',
    ruleId: 'phase5_edge_config_updated',
    tool: 'edge-waf-sync',
    action: `更新邊緣防火牆設定：EdgeOne=${safeConfig.edgeone.enabled && safeConfig.edgeone.configured ? 'ON' : 'OFF'} / Cloudflare=${safeConfig.cloudflare.enabled && safeConfig.cloudflare.configured ? 'ON' : 'OFF'} / AutoSync=${safeConfig.autoSyncOnBlock ? 'ON' : 'OFF'}`,
    outcome: 'EDGE_WAF_CONFIG_SAVED',
    node0Approved: true,
    note: '金鑰僅存於本機 0600 設定檔，前端絕不回傳明文密鑰'
  })
  void persistAuditToDb(auditEntry)

  return {
    ok: true,
    config: safeConfig
  }
})
