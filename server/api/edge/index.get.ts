import { getEdgeWafStore } from '../../utils/getStore'
import { getShieldConfig } from '../../utils/runtimeConfig'

export default defineEventHandler((event) => {
  const config = getShieldConfig(event)
  const edgeStore = getEdgeWafStore()
  const safeConfig = edgeStore.getSafePublicConfig(config)
  const state = edgeStore.readState()

  return {
    ok: true,
    config: safeConfig,
    syncedIpCount: Object.keys(state.syncedIps || {}).length,
    syncedIps: state.syncedIps || {},
    logs: (state.logs || []).slice(0, 25)
  }
})
