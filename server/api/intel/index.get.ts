import { getQuery } from 'h3'
import { getIntelSyncStatus } from '../../utils/intelSyncState'
import { getDatabaseStatus, queryVulnerabilityIntelWithHostMatch } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const query = getQuery(event)
  const ecosystem = String(query.ecosystem || 'ALL').toUpperCase()
  const severity = String(query.severity || 'ALL').toUpperCase()
  const search = String(query.q || '').trim()
  const onlyAffected = String(query.onlyAffected || '') === '1' || String(query.onlyAffected || '').toLowerCase() === 'true'
  const page = Math.max(1, Number(query.page || 1))
  const pageSize = Math.min(Math.max(10, Number(query.pageSize || 100)), 200)

  const [database, result] = await Promise.all([
    getDatabaseStatus(),
    queryVulnerabilityIntelWithHostMatch({ ecosystem, severity, search, onlyAffected, page, pageSize })
  ])

  return {
    database,
    syncStatus: getIntelSyncStatus(),
    hostProfile: result.hostProfile,
    hostImpact: result.hostImpact,
    stats: result.stats,
    pagination: result.pagination,
    items: result.items
  }
})
