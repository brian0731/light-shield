import { fetchLatestNvdCves } from '../../utils/cveCatalog.mjs'
import {
  seedCuratedVulnerabilityIntel,
  upsertVulnerabilityIntel
} from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const body = (await readBody(event).catch(() => ({}))) || {}
  const mode = String(body?.mode || 'curated').toLowerCase()

  if (mode === 'nvd') {
    const ecosystems = Array.isArray(body?.ecosystems) && body.ecosystems.length > 0
      ? body.ecosystems
      : ['NODEJS', 'PHP']
    const { results, errors } = await fetchLatestNvdCves({ ecosystems, perEcosystem: 6 })
    let savedCount = 0
    let storage = 'local-json-fallback'
    for (const item of results) {
      const res = await upsertVulnerabilityIntel(item)
      storage = res.storage
      savedCount++
    }
    return {
      ok: true,
      mode: 'nvd',
      savedCount,
      storage,
      errors
    }
  }

  const seeded = await seedCuratedVulnerabilityIntel()
  return {
    ok: true,
    mode: 'curated',
    ...seeded,
    errors: []
  }
})
