import { getCircuitBreaker } from '../../utils/circuitBreakerEngine.mjs'
import { listVirtualPatches, syncVirtualPatchesToNginx } from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'

export default defineEventHandler(async (event) => {
  const config = getShieldConfig(event)
  const cb = getCircuitBreaker()
  cb.configure({
    maxDistinctIps: config.cbMaxDistinctIps,
    maxTrafficRatio: config.cbMaxTrafficRatio,
    watchHours: config.cbWatchHours
  })

  const items = await listVirtualPatches()
  const nginxSync = await syncVirtualPatchesToNginx()

  return {
    stats: {
      total: items.length,
      active: items.filter((i: any) => i.status === 'ACTIVE').length,
      draft: items.filter((i: any) => i.status === 'DRAFT').length,
      tripped: items.filter((i: any) => i.status === 'TRIPPED').length,
      disabled: items.filter((i: any) => i.status === 'DISABLED').length
    },
    circuitBreaker: {
      enabled: config.cbEnabled,
      ...cb.getSnapshot()
    },
    nginxSync,
    items
  }
})
