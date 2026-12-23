import { createError, getRequestHeader } from 'h3'
import { getShieldStore } from '../../utils/getStore'
import { detectLocalHostStack, normalizeHostStackInput } from '../../utils/hostFingerprintEngine.mjs'
import {
  persistAuditToDb,
  queryVulnerabilityIntelWithHostMatch,
  saveHostAssetProfile
} from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'

export default defineEventHandler(async (event) => {
  const config = getShieldConfig(event)
  const suppliedSecret = getRequestHeader(event, 'x-cron-secret')
  if (suppliedSecret !== undefined && suppliedSecret !== config.cronSecret) {
    throw createError({ statusCode: 401, statusMessage: 'Invalid x-cron-secret' })
  }

  const body = (await readBody(event).catch(() => ({}))) || {}
  const mode = String(body?.mode || 'report').toLowerCase()

  const profileInput =
    mode === 'detect'
      ? detectLocalHostStack()
      : normalizeHostStackInput({
          hostname: body.hostname,
          osRelease: body.osRelease,
          nodeVersion: body.nodeVersion ?? body.node,
          phpVersion: body.phpVersion ?? body.php,
          phpVersions: body.phpVersions,
          mysqlVersion: body.mysqlVersion ?? body.mysql,
          nginxVersion: body.nginxVersion ?? body.nginx,
          source: body.source || (suppliedSecret ? 'aapanel-cron-fingerprint' : 'node0-manual')
        })

  const saved = await saveHostAssetProfile(profileInput)
  const matched = await queryVulnerabilityIntelWithHostMatch({
    page: 1,
    pageSize: 10,
    onlyAffected: true,
    hostProfile: saved.profile
  })

  // Write tamper-evident SHA-256 audit log
  const store = getShieldStore(event)
  const p = saved.profile
  const auditEntry = store.appendAudit({
    decision: 'ALLOW',
    risk: matched.hostImpact.affectedCritical > 0 ? 'HIGH' : 'LOW',
    ruleId: 'phase4_host_fingerprint',
    tool: 'host-fingerprint',
    action: `主機軟體指紋更新 (${p.source}): Node=${p.nodeVersion || '無'} PHP=[${p.phpVersions.join(',') || '無'}] MySQL=${p.mysqlVersion || '無'} Nginx=${p.nginxVersion || '無'}`,
    outcome: `affected=${matched.hostImpact.affectedTotal} (critical=${matched.hostImpact.affectedCritical})`,
    node0Approved: true,
    note: `storage=${saved.storage}`
  })
  void persistAuditToDb(auditEntry)

  return {
    ok: true,
    storage: saved.storage,
    hostProfile: saved.profile,
    hostImpact: matched.hostImpact,
    topAffected: matched.items
  }
})
