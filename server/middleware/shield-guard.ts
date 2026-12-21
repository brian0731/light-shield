import { getRequestHeader, getRequestIP, setResponseStatus } from 'h3'
import { getShieldStore } from '../utils/getStore'
import { getShieldConfig } from '../utils/runtimeConfig'
import { parseAllowlist } from '../utils/shieldCore.mjs'

const DASHBOARD_SAFE_PREFIXES = [
  '/',
  '/_nuxt',
  '/api/overview',
  '/api/inspect',
  '/api/approvals',
  '/api/blocks',
  '/api/reports'
]

export default defineEventHandler((event) => {
  const url = event.node.req.url || '/'
  if (
    url === '/' ||
    DASHBOARD_SAFE_PREFIXES.some((prefix) => prefix !== '/' && url.startsWith(prefix))
  ) {
    return
  }

  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const forwarded = getRequestHeader(event, 'x-forwarded-for')?.split(',')[0]?.trim()
  const ip = forwarded || getRequestIP(event, { xForwardedFor: true }) || '127.0.0.1'

  if (allowlist.includes(ip)) return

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
