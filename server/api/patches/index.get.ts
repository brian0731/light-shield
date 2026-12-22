import { listVirtualPatches, syncVirtualPatchesToNginx } from '../../utils/prismaDb'

export default defineEventHandler(async () => {
  const items = await listVirtualPatches()
  const nginxSync = await syncVirtualPatchesToNginx()

  return {
    stats: {
      total: items.length,
      active: items.filter((i: any) => i.status === 'ACTIVE').length,
      draft: items.filter((i: any) => i.status === 'DRAFT').length,
      disabled: items.filter((i: any) => i.status === 'DISABLED').length
    },
    nginxSync,
    items
  }
})
