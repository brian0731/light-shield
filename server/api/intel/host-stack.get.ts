import { getHostAssetProfile, queryVulnerabilityIntelWithHostMatch } from '../../utils/prismaDb'

export default defineEventHandler(async () => {
  const hostProfile = await getHostAssetProfile()
  const matched = await queryVulnerabilityIntelWithHostMatch({
    page: 1,
    pageSize: 10,
    onlyAffected: true,
    hostProfile
  })

  return {
    ok: true,
    hostProfile,
    hostImpact: matched.hostImpact,
    topAffected: matched.items
  }
})
