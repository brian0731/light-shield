import type { H3Event } from 'h3'

function parsePositiveMinutes(value: unknown, fallback = 30): number {
  const num = Number(value)
  if (Number.isFinite(num) && num > 0) {
    return Math.min(Math.round(num), 43200)
  }
  return fallback
}

function parseBooleanFlag(value: unknown, fallback = false): boolean {
  if (typeof value === 'boolean') return value
  if (value === undefined || value === null || value === '') return fallback
  const normalized = String(value).trim().toLowerCase()
  if (['true', '1', 'yes', 'on'].includes(normalized)) return true
  if (['false', '0', 'no', 'off'].includes(normalized)) return false
  return fallback
}

/**
 * Resolve Light Shield runtime config with live process.env priority.
 * Prevents production builds from ignoring .env edits (such as TEMP_BLOCK_MINUTES
 * or DASHBOARD_ALLOWLIST_ONLY) when users edit .env and restart without rebuilding.
 */
export function getShieldConfig(event?: H3Event) {
  const rc = event ? useRuntimeConfig(event) : useRuntimeConfig()

  const envBlockMinutes = process.env.TEMP_BLOCK_MINUTES ?? process.env.NUXT_TEMP_BLOCK_MINUTES
  const envAllowlistOnly =
    process.env.DASHBOARD_ALLOWLIST_ONLY ?? process.env.NUXT_DASHBOARD_ALLOWLIST_ONLY
  const envTrustCf =
    process.env.TRUST_CF_CONNECTING_IP ?? process.env.NUXT_TRUST_CF_CONNECTING_IP

  return {
    difyApiUrl: process.env.DIFY_API_URL || String(rc.difyApiUrl || ''),
    difyApiKey: process.env.DIFY_API_KEY || String(rc.difyApiKey || ''),
    difyMode: process.env.DIFY_MODE || String(rc.difyMode || 'workflow'),
    adminAllowlistIps:
      process.env.ADMIN_ALLOWLIST_IPS || String(rc.adminAllowlistIps || '127.0.0.1,::1'),
    cronSecret: process.env.CRON_SECRET || String(rc.cronSecret || 'change-me-on-aapanel'),
    tempBlockMinutes: parsePositiveMinutes(
      envBlockMinutes !== undefined && envBlockMinutes !== '' ? envBlockMinutes : rc.tempBlockMinutes,
      30
    ),
    dashboardAllowlistOnly: parseBooleanFlag(
      envAllowlistOnly !== undefined && envAllowlistOnly !== ''
        ? envAllowlistOnly
        : rc.dashboardAllowlistOnly,
      false
    ),
    trustCfConnectingIp: parseBooleanFlag(
      envTrustCf !== undefined && envTrustCf !== '' ? envTrustCf : rc.trustCfConnectingIp,
      false
    )
  }
}
