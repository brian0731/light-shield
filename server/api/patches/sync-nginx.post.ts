import { syncVirtualPatchesToNginx } from '../../utils/prismaDb'

export default defineEventHandler(async () => {
  const nginxSync = await syncVirtualPatchesToNginx()
  return { ok: true, nginxSync }
})
