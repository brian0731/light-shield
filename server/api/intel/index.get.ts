import { getQuery } from 'h3'
import { getIntelSyncStatus } from '../../utils/intelSyncState'
import { getDatabaseStatus, listVulnerabilityIntel } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const query = getQuery(event)
  const ecosystem = String(query.ecosystem || 'ALL').toUpperCase()
  const [database, allItems] = await Promise.all([
    getDatabaseStatus(),
    listVulnerabilityIntel('ALL')
  ])

  const items =
    ecosystem && ecosystem !== 'ALL'
      ? allItems.filter((i: any) => String(i.ecosystem).toUpperCase() === ecosystem)
      : allItems

  const activePatternCount = allItems.filter((i: any) => i.enabled && i.detectionPattern).length
  const totalHits = allItems.reduce((sum: number, i: any) => sum + Number(i.hitCount || 0), 0)

  return {
    database,
    syncStatus: getIntelSyncStatus(),
    stats: {
      total: allItems.length,
      nodejs: allItems.filter((i: any) => i.ecosystem === 'NODEJS').length,
      mysql: allItems.filter((i: any) => i.ecosystem === 'MYSQL').length,
      php: allItems.filter((i: any) => i.ecosystem === 'PHP').length,
      nginx: allItems.filter((i: any) => i.ecosystem === 'NGINX').length,
      activePatternCount,
      totalHits
    },
    items
  }
})
