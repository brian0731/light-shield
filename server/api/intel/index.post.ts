import { createError } from 'h3'
import { compileSafePattern } from '../../utils/cveCatalog.mjs'
import { upsertVulnerabilityIntel } from '../../utils/prismaDb'

export default defineEventHandler(async (event) => {
  const body = await readBody(event)
  const cveId = String(body?.cveId || '').trim()
  const title = String(body?.title || '').trim()
  const pattern = String(body?.detectionPattern || '').trim()

  if (!cveId || !title) {
    throw createError({
      statusCode: 400,
      statusMessage: '請填寫漏洞編號（例如 CVE-2025-12345）與標題。'
    })
  }

  if (pattern && !compileSafePattern(pattern)) {
    throw createError({
      statusCode: 400,
      statusMessage: '偵測正則表達式語法無效或有 ReDoS 風險，請修正後再儲存。'
    })
  }

  const res = await upsertVulnerabilityIntel({
    cveId,
    ecosystem: body?.ecosystem || 'NODEJS',
    title,
    severity: body?.severity || 'HIGH',
    cvssScore: body?.cvssScore,
    affectedVersions: body?.affectedVersions || '',
    descriptionZh: body?.descriptionZh || '',
    detectionPattern: pattern,
    remediationZh: body?.remediationZh || '',
    aiDefenseNoteZh: body?.aiDefenseNoteZh || '',
    sourceUrl: body?.sourceUrl || '',
    publishedAt: body?.publishedAt || new Date().toISOString(),
    enabled: body?.enabled !== false
  })

  return { ok: true, ...res }
})
