import { createError, getRouterParam } from 'h3'
import { toggleVulnerabilityIntel } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const cveId = decodeURIComponent(getRouterParam(event, 'cveId') || '')
  const body = await readBody(event)
  if (!cveId) {
    throw createError({ statusCode: 400, statusMessage: 'Missing cveId' })
  }
  const updated = await toggleVulnerabilityIntel(cveId, Boolean(body?.enabled))
  if (!updated) {
    throw createError({ statusCode: 404, statusMessage: 'Vulnerability record not found' })
  }
  return { ok: true, item: updated }
})
