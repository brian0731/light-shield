import { evaluateVirtualPatchesOnRequest } from '../../utils/virtualPatchEngine.mjs'
import { listVirtualPatches } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const body = (await readBody(event).catch(() => ({}))) || {}
  const rules = await listVirtualPatches()
  const headers: Record<string, string> = {}
  if (body?.headerName && body?.headerValue) {
    headers[String(body.headerName)] = String(body.headerValue)
  }
  const result = evaluateVirtualPatchesOnRequest(
    {
      uri: body?.uri || '/',
      userAgent: body?.userAgent || '',
      headers
    },
    rules
  )
  return { ok: true, ...result }
})
