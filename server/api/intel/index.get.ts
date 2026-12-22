import { getQuery } from 'h3'
import { getIntelSyncStatus } from '../../utils/intelSyncState'
import { getDatabaseStatus, queryVulnerabilityIntel } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const query = getQuery(event)
  const ecosystem = String(query.ecosystem || 'ALL').toUpperCase()
  const severity = String(query.severity || 'ALL').toUpperCase()
  const search = String(query.q || '').trim()
  const page = Math.max(1, Number(query.page || 1))
  const pageSize = Math.min(Math.max(10, Number(query.pageSize || 100)), 200)

  const [database, result] = await Promise.all([
    getDatabaseStatus(),
    queryVulnerabilityIntel({ ecosystem, severity, search, page, pageSize })
  ])

  return {
    database,
    syncStatus: getIntelSyncStatus(),
    stats: result.stats,
    pagination: result.pagination,
    items: result.items
  }
})
