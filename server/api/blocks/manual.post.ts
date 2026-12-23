import { createError } from 'h3'
import { isValidNginxIp } from '../../utils/auditStore.mjs'
import { syncBlockIpToEdges } from '../../utils/edgeWafEngine.mjs'
import { getEdgeWafStore, getGeoCache, getShieldStore } from '../../utils/getStore'
import { persistAuditToDb, persistBlockToDb } from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'
import { normalizeIp, parseAllowlist } from '../../utils/shieldCore.mjs'

const LOOPBACK_PROTECTED = new Set(['127.0.0.1', '::1', '0.0.0.0', '::'])

export default defineEventHandler(async (event) => {
  const body = await readBody(event)
  const ip = normalizeIp(body?.ip || '')

  if (!ip || !isValidNginxIp(ip)) {
    throw createError({
      statusCode: 400,
      statusMessage: '請輸入合法的 IPv4 或 IPv6 位址（例如 203.0.113.88）。'
    })
  }

  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)

  if (LOOPBACK_PROTECTED.has(ip) || allowlist.includes(ip)) {
    throw createError({
      statusCode: 400,
      statusMessage: `不可封鎖 0 號節點白名單或本機 IP（${ip}），已啟動防鎖死保護。`
    })
  }

  const isPermanent =
    Boolean(body?.permanent) ||
    String(body?.duration || '').toLowerCase() === 'permanent' ||
    Number(body?.minutes) === -1

  const requestedMinutes = isPermanent ? -1 : Number(body?.minutes || 60)
  const reasonInput = String(body?.reasonZh || '').trim()
  const reasonZh =
    reasonInput ||
    (isPermanent ? '0 號節點手動永久封鎖（全站 Nginx 生效）' : '0 號節點手動封鎖（全站 Nginx 生效）')

  const store = getShieldStore()
  const geoCache = getGeoCache()
  const blockInfo = store.addTempBlock(ip, reasonZh, requestedMinutes, 'node0-manual', {
    isTest: false,
    permanent: isPermanent
  })
  const nginxSync = store.syncNginxBlocklist({ allowlist })

  const auditEntry = store.appendAudit({
    decision: 'DENY',
    risk: 'HIGH',
    ruleId: 'node0_manual_block',
    tool: 'node0-monitor',
    action: isPermanent
      ? `Manual permanent block ${ip}`
      : `Manual block ${ip} for ${blockInfo.durationMinutes}m`,
    outcome: isPermanent ? 'PERMANENT_BLOCK_BY_NODE0' : `MANUAL_BLOCK_${blockInfo.durationMinutes}M`,
    node0Approved: true,
    note: reasonZh
  })

  const cachedGeo = geoCache.getCached(ip)
  const edgeStore = getEdgeWafStore()
  const [edgeSync] = await Promise.all([
    syncBlockIpToEdges({ ip, reasonZh, allowlist, envCfg: config, edgeStore }).catch(() => ({
      attempted: false,
      results: []
    })),
    persistBlockToDb(blockInfo, cachedGeo?.label || '').catch(() => {}),
    persistAuditToDb(auditEntry).catch(() => {})
  ])

  return {
    ok: true,
    blockInfo,
    nginxSync,
    edgeSync
  }
})
