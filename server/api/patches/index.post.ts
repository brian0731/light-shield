import { createError } from 'h3'
import { upsertVirtualPatchRule } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const body = await readBody(event)
  if (!body?.cveId || !body?.title) {
    throw createError({
      statusCode: 400,
      statusMessage: '請填寫 CVE 編號與虛擬補丁標題。'
    })
  }
  try {
    const res = await upsertVirtualPatchRule({
      ...body,
      status: 'DRAFT', // Always start as DRAFT until Node 0 approves!
      aiProvider: body?.aiProvider || 'node0-custom'
    })
    return { ok: true, ...res }
  } catch (err: any) {
    throw createError({
      statusCode: 400,
      statusMessage: err?.message || '虛擬補丁規則不合法'
    })
  }
})
