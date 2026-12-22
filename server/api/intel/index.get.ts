import { getQuery } from 'h3'
import { getDatabaseStatus, listVulnerabilityIntel } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const query = getQuery(event)
  const ecosystem = String(query.ecosystem || 'ALL').toUpperCase()
  const [database, items] = await Promise.all([
    getDatabaseStatus(),
    listVulnerabilityIntel(ecosystem)
  ])

  const activePatternCount = items.filter((i: any) => i.enabled && i.detectionPattern).length
  const totalHits = items.reduce((sum: number, i: any) => sum + Number(i.hitCount || 0), 0)

  return {
    database,
    stats: {
      total: items.length,
      nodejs: items.filter((i: any) => i.ecosystem === 'NODEJS').length,
      php: items.filter((i: any) => i.ecosystem === 'PHP').length,
      activePatternCount,
      totalHits
    },
    items
  }
})
