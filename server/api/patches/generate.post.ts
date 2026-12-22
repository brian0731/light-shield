import { createError } from 'h3'
import {
  CURATED_VIRTUAL_PATCH_TEMPLATES,
  generateVirtualPatchDraft
} from '../../utils/virtualPatchEngine.mjs'
import { listVulnerabilityIntel, upsertVirtualPatchRule } from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'

export default defineEventHandler(async (event) => {
  const body = (await readBody(event).catch(() => ({}))) || {}
  const config = getShieldConfig(event)
  const mode = String(body?.mode || 'single').toLowerCase()

  if (mode === 'curated') {
    const saved = []
    for (const tpl of CURATED_VIRTUAL_PATCH_TEMPLATES) {
      const res = await upsertVirtualPatchRule({
        ...tpl,
        status: 'DRAFT',
        aiProvider: 'curated-verified-template'
      })
      saved.push(res.item)
    }
    return {
      ok: true,
      mode: 'curated',
      count: saved.length,
      items: saved
    }
  }

  const cveId = String(body?.cveId || '').trim()
  if (!cveId) {
    throw createError({ statusCode: 400, statusMessage: '請提供 cveId 或選擇 mode: curated。' })
  }

  const allIntel = await listVulnerabilityIntel('ALL')
  const found =
    allIntel.find((i: any) => String(i.cveId).toUpperCase() === cveId.toUpperCase()) || {
      cveId,
      ecosystem: body?.ecosystem || 'OTHER',
      title: body?.title || cveId,
      severity: body?.severity || 'HIGH',
      descriptionZh: body?.descriptionZh || '',
      detectionPattern: body?.detectionPattern || ''
    }

  const draft = await generateVirtualPatchDraft(found, {
    difyApiUrl: config.difyApiUrl,
    difyApiKey: config.difyApiKey,
    difyMode: config.difyMode
  })

  const res = await upsertVirtualPatchRule({ ...draft, status: 'DRAFT' })
  return {
    ok: true,
    mode: 'single',
    ...res
  }
})
