import { createError, getRouterParam } from 'h3'
import { deleteVulnerabilityIntel } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const cveId = decodeURIComponent(getRouterParam(event, 'cveId') || '')
  if (!cveId) {
    throw createError({ statusCode: 400, statusMessage: 'Missing cveId' })
  }
  const deleted = await deleteVulnerabilityIntel(cveId)
  if (!deleted) {
    throw createError({ statusCode: 404, statusMessage: 'Vulnerability record not found' })
  }
  return { ok: true, cveId }
})
