import { getShieldStore } from '../../utils/getStore'
import { getShieldConfig } from '../../utils/runtimeConfig'
import { parseAllowlist } from '../../utils/shieldCore.mjs'

export default defineEventHandler((event) => {
  const config = getShieldConfig(event)
  const allowlist = parseAllowlist(config.adminAllowlistIps)
  const store = getShieldStore()
  const nginxSync = store.syncNginxBlocklist({ allowlist })
  return {
    ok: true,
    nginxSync
  }
})
