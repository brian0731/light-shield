import fs from 'node:fs'
import path from 'node:path'
import type { H3Event } from 'h3'

let cachedEnvMtimeMs = -1
let cachedEnvMap: Record<string, string> = {}

/**
 * Fallback parser for `<cwd>/.env` (cached by mtime) so runtime config still works
 * even if aaPanel / PM2 launches Node without `--env-file-if-exists=.env`.
 */
function readDotEnvCached(): Record<string, string> {
  const envPath = path.resolve(process.cwd(), '.env')
  try {
    const stat = fs.statSync(envPath)
    if (stat.mtimeMs === cachedEnvMtimeMs) return cachedEnvMap
    const raw = fs.readFileSync(envPath, 'utf8')
    const map: Record<string, string> = {}
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim()
      if (!trimmed || trimmed.startsWith('#')) continue
      const eqIdx = trimmed.indexOf('=')
      if (eqIdx <= 0) continue
      const key = trimmed.slice(0, eqIdx).trim()
      let val = trimmed.slice(eqIdx + 1).trim()
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1)
      }
      if (key) map[key] = val
    }
    cachedEnvMtimeMs = stat.mtimeMs
    cachedEnvMap = map
    return map
  } catch {
    return {}
  }
}

function getEnvValue(key: string, dotEnv: Record<string, string>): string | undefined {
  const procVal = process.env[key]
  if (procVal !== undefined && procVal !== '') return procVal
  const fileVal = dotEnv[key]
  if (fileVal !== undefined && fileVal !== '') return fileVal
  return undefined
}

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
 * Resolve Light Shield runtime config with live process.env + .env file priority.
 * Prevents production builds or aaPanel launchers without --env-file from ignoring .env edits.
 */
export function getShieldConfig(event?: H3Event) {
  const rc = event ? useRuntimeConfig(event) : useRuntimeConfig()
  const dotEnv = readDotEnvCached()

  const envBlockMinutes =
    getEnvValue('TEMP_BLOCK_MINUTES', dotEnv) ?? getEnvValue('NUXT_TEMP_BLOCK_MINUTES', dotEnv)
  const envAllowlistOnly =
    getEnvValue('DASHBOARD_ALLOWLIST_ONLY', dotEnv) ??
    getEnvValue('NUXT_DASHBOARD_ALLOWLIST_ONLY', dotEnv)
  const envTrustCf =
    getEnvValue('TRUST_CF_CONNECTING_IP', dotEnv) ??
    getEnvValue('NUXT_TRUST_CF_CONNECTING_IP', dotEnv)
  const envAutoPermBlock =
    getEnvValue('AUTO_PERMANENT_BLOCK_CRITICAL', dotEnv) ??
    getEnvValue('NUXT_AUTO_PERMANENT_BLOCK_CRITICAL', dotEnv)
  const envAutoVpatch =
    getEnvValue('AUTO_ACTIVATE_VPATCH_ON_CRITICAL', dotEnv) ??
    getEnvValue('NUXT_AUTO_ACTIVATE_VPATCH_ON_CRITICAL', dotEnv)
  const envCbEnabled = getEnvValue('CB_ENABLED', dotEnv)
  const envCbMaxIps = getEnvValue('CB_MAX_DISTINCT_IPS', dotEnv)
  const envCbMaxRatio = getEnvValue('CB_MAX_TRAFFIC_RATIO', dotEnv)
  const envCbWatchHours = getEnvValue('CB_WATCH_HOURS', dotEnv)
  const envAiGreyZoneOnly = getEnvValue('AI_GREY_ZONE_ONLY', dotEnv)
  const envAiCooldownMinutes = getEnvValue('AI_COOLDOWN_MINUTES', dotEnv)

  return {
    difyApiUrl: getEnvValue('DIFY_API_URL', dotEnv) || String(rc.difyApiUrl || ''),
    difyApiKey: getEnvValue('DIFY_API_KEY', dotEnv) || String(rc.difyApiKey || ''),
    difyMode: getEnvValue('DIFY_MODE', dotEnv) || String(rc.difyMode || 'workflow'),
    aiGreyZoneOnly: parseBooleanFlag(envAiGreyZoneOnly, true),
    aiCooldownMinutes: Math.max(5, Math.min(1440, Math.round(Number(envAiCooldownMinutes || 60) || 60))),
    adminAllowlistIps:
      getEnvValue('ADMIN_ALLOWLIST_IPS', dotEnv) || String(rc.adminAllowlistIps || '127.0.0.1,::1'),
    cronSecret:
      getEnvValue('CRON_SECRET', dotEnv) || String(rc.cronSecret || 'change-me-on-aapanel'),
    tempBlockMinutes: parsePositiveMinutes(
      envBlockMinutes !== undefined ? envBlockMinutes : rc.tempBlockMinutes,
      30
    ),
    dashboardAllowlistOnly: parseBooleanFlag(
      envAllowlistOnly !== undefined ? envAllowlistOnly : rc.dashboardAllowlistOnly,
      false
    ),
    trustCfConnectingIp: parseBooleanFlag(
      envTrustCf !== undefined ? envTrustCf : rc.trustCfConnectingIp,
      false
    ),
    autoPermanentBlockOnCritical: parseBooleanFlag(envAutoPermBlock, true),
    autoActivateVirtualPatch: parseBooleanFlag(envAutoVpatch, true),
    cbEnabled: parseBooleanFlag(envCbEnabled, true),
    cbMaxDistinctIps: Math.max(5, Math.min(500, Math.round(Number(envCbMaxIps || 25) || 25))),
    cbMaxTrafficRatio: Math.max(0.1, Math.min(0.95, Number(envCbMaxRatio || 0.4) || 0.4)),
    cbWatchHours: Math.max(1, Math.min(720, Math.round(Number(envCbWatchHours || 24) || 24))),
    googleMapsApiKey:
      getEnvValue('GOOGLE_MAPS_API_KEY', dotEnv) ||
      getEnvValue('NUXT_GOOGLE_MAPS_API_KEY', dotEnv) ||
      String(rc.googleMapsApiKey || ''),
    databaseUrl:
      getEnvValue('DATABASE_URL', dotEnv) ||
      getEnvValue('NUXT_DATABASE_URL', dotEnv) ||
      String(rc.databaseUrl || ''),
    nvdApiKey:
      getEnvValue('NVD_API_KEY', dotEnv) ||
      getEnvValue('NUXT_NVD_API_KEY', dotEnv) ||
      String(rc.nvdApiKey || ''),
    // Phase 5: Optional Edge WAF bidirectional sync (Tencent Cloud EdgeOne & Cloudflare)
    edgeSyncAutoOnBlock: parseBooleanFlag(getEnvValue('EDGE_SYNC_AUTO_ON_BLOCK', dotEnv), true),
    edgeoneSecretId: getEnvValue('EDGEONE_SECRET_ID', dotEnv) || '',
    edgeoneSecretKey: getEnvValue('EDGEONE_SECRET_KEY', dotEnv) || '',
    edgeoneZoneId: getEnvValue('EDGEONE_ZONE_ID', dotEnv) || '',
    edgeoneIpGroupId: getEnvValue('EDGEONE_IP_GROUP_ID', dotEnv) || '',
    edgeoneIpGroupName: getEnvValue('EDGEONE_IP_GROUP_NAME', dotEnv) || 'light-shield-blocklist',
    edgeoneEndpoint: getEnvValue('EDGEONE_ENDPOINT', dotEnv) || 'teo.tencentcloudapi.com',
    cfApiToken: getEnvValue('CF_API_TOKEN', dotEnv) || '',
    cfZoneId: getEnvValue('CF_ZONE_ID', dotEnv) || ''
  }
}
