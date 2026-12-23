import { edgeOneModifyIp, syncBlockIpToEdges } from '../../utils/edgeWafEngine.mjs'
import { getEdgeWafStore, getShieldStore } from '../../utils/getStore'
import { persistAuditToDb } from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'
import { parseAllowlist } from '../../utils/shieldCore.mjs'

export default defineEventHandler(async (event) => {
  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const shieldStore = getShieldStore()
  const edgeStore = getEdgeWafStore()
  const eff = edgeStore.resolveEffectiveConfig(config)

  const state = shieldStore.loadState()
  const prodIps = Object.values(state.tempBlocks || {})
    .filter((b: any) => b && !b.isTest && b.ip && !allowlist.includes(b.ip))
    .map((b: any) => String(b.ip))

  if (prodIps.length === 0) {
    return { ok: true, totalIps: 0, results: [], messageZh: '目前沒有需要同步的正式封鎖 IP。' }
  }

  const results: any[] = []

  // Batch append to EdgeOne in 1 single API call (clean & fast!)
  if (eff.edgeone.enabled && eff.edgeone.configured) {
    const eoRes = await edgeOneModifyIp(eff.edgeone, 'append', prodIps).catch((err) => ({
      ok: false,
      provider: 'edgeone',
      error: err?.message || 'EdgeOne 批次同步失敗'
    }))
    results.push(eoRes)
    edgeStore.recordSyncLog({
      action: 'BULK_SYNC',
      ip: `${prodIps.length} IPs`,
      provider: 'edgeone',
      ok: Boolean(eoRes.ok),
      message: eoRes.ok ? (eoRes as any).messageZh : (eoRes as any).error
    })
  }

  // Push each IP to Cloudflare (capped to 25 per manual batch to respect API rate limits)
  if (eff.cloudflare.enabled && eff.cloudflare.configured) {
    const batch = prodIps.slice(0, 25)
    let okCount = 0
    let failCount = 0
    for (const ip of batch) {
      const r = await syncBlockIpToEdges({
        ip,
        reasonZh: 'Light Shield 批次邊緣同步',
        allowlist,
        envCfg: {
          ...config,
          edgeoneSecretId: '',
          edgeoneSecretKey: ''
        },
        edgeStore,
        force: true
      })
      const cfRes = r.results.find((x: any) => x.provider === 'cloudflare')
      if (cfRes?.ok) okCount++
      else failCount++
    }
    results.push({
      ok: failCount === 0,
      provider: 'cloudflare',
      messageZh: `Cloudflare 批次同步完成：成功 ${okCount} 筆${failCount > 0 ? `，失敗 ${failCount} 筆` : ''}`
    })
  }

  if (results.length === 0) {
    return {
      ok: false,
      totalIps: prodIps.length,
      results: [],
      messageZh: '尚未啟用任何邊緣 CDN 服務（EdgeOne / Cloudflare），請先填寫並啟用。'
    }
  }

  const auditEntry = shieldStore.appendAudit({
    decision: 'DENY',
    risk: 'MEDIUM',
    ruleId: 'phase5_edge_bulk_sync',
    tool: 'edge-waf-sync',
    action: `批次推送 ${prodIps.length} 筆正式封鎖 IP 至邊緣 CDN`,
    outcome: results.every((r) => r.ok) ? 'EDGE_BULK_SYNC_OK' : 'EDGE_BULK_SYNC_PARTIAL',
    node0Approved: true,
    note: results.map((r) => `${r.provider}:${r.ok ? 'OK' : r.error}`).join(' | ')
  })
  void persistAuditToDb(auditEntry)

  return {
    ok: results.every((r) => r.ok),
    totalIps: prodIps.length,
    results,
    messageZh: results.map((r) => r.messageZh || r.error).join('；')
  }
})
