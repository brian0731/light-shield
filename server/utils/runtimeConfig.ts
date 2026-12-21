import type { H3Event } from 'h3'

function parsePositiveMinutes(value: unknown, fallback = 30): number {
  const num = Number(value)
  if (Number.isFinite(num) && num > 0) {
    return Math.min(Math.round(num), 43200)
  }
  return fallback
}

/**
 * Resolve Light Shield runtime config with live process.env priority.
 * Prevents production builds from ignoring .env edits (such as TEMP_BLOCK_MINUTES)
 * when users edit .env and restart without running `npm run build` again.
 */
export function getShieldConfig(event?: H3Event) {
  const rc = event ? useRuntimeConfig(event) : useRuntimeConfig()

  const envBlockMinutes = process.env.TEMP_BLOCK_MINUTES ?? process.env.NUXT_TEMP_BLOCK_MINUTES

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
    )
  }
}
