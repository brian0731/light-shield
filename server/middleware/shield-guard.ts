import { getRequestHeader, getRequestIP, setResponseStatus } from 'h3'
import { getShieldStore } from '../utils/getStore'
import { getShieldConfig } from '../utils/runtimeConfig'
import {
  isDashboardAccessAllowed,
  isLocalHostHeader,
  parseAllowlist,
  resolveClientIp
} from '../utils/shieldCore.mjs'

const DASHBOARD_SAFE_PREFIXES = [
  '/',
  '/_nuxt',
  '/api/overview',
  '/api/inspect',
  '/api/approvals',
  '/api/blocks',
  '/api/reports',
  '/api/intel',
  '/api/patches',
  '/api/edge'
]

export default defineEventHandler((event) => {
  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const host = getRequestHeader(event, 'host') || ''

  const ip = resolveClientIp({
    cfConnectingIp: getRequestHeader(event, 'cf-connecting-ip') || '',
    xRealIp: getRequestHeader(event, 'x-real-ip') || '',
    xForwardedFor: getRequestHeader(event, 'x-forwarded-for') || '',
    remoteAddress:
      getRequestIP(event, { xForwardedFor: false }) ||
      event.node.req.socket?.remoteAddress ||
      '127.0.0.1',
    trustCfConnectingIp: config.trustCfConnectingIp
  })

  // Expose resolved client IP to downstream handlers (e.g. /api/overview diagnostic badge)
  event.context.shieldClientIp = ip

  // Application-level allowlist lock: survives aaPanel Nginx config rewrites!
  if (config.dashboardAllowlistOnly && !isDashboardAccessAllowed(ip, allowlist, { host })) {
    setResponseStatus(event, 403)
    const missingProxyHeader = (ip === '127.0.0.1' || ip === '::1') && !isLocalHostHeader(host)
    return {
      blocked: true,
      code: 'DASHBOARD_ALLOWLIST_ONLY',
      message: 'Access restricted to Node 0 allowlist IPs.',
      clientIp: ip,
      ...(missingProxyHeader
        ? {
            hint: 'Nginx reverse proxy did not forward X-Real-IP / X-Forwarded-For header to Node.'
          }
        : {})
    }
  }

  const url = event.node.req.url || '/'
  if (
    url === '/' ||
    DASHBOARD_SAFE_PREFIXES.some((prefix) => prefix !== '/' && url.startsWith(prefix))
  ) {
    return
  }

  if (isDashboardAccessAllowed(ip, allowlist, { host })) return

  const store = getShieldStore()
  const activeBlock = store.isBlocked(ip)
  if (activeBlock) {
    setResponseStatus(event, 429)
    return {
      blocked: true,
      message: 'Temporarily rate-limited by Light Shield (Node 0 Guard).',
      expiresAt: activeBlock.expiresAt
    }
  }
})
