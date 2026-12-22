import { createError } from 'h3'
import { getShieldStore } from '../../utils/getStore'
import {
  listVirtualPatches,
  persistAuditToDb,
  setVirtualPatchStatus,
  upsertVirtualPatchRule
} from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'
import {
  CURATED_VIRTUAL_PATCH_TEMPLATES,
  generateVirtualPatchDraft,
  matchVirtualPatchForIntrusion
} from '../../utils/virtualPatchEngine.mjs'

export default defineEventHandler(async (event) => {
  const body = (await readBody(event).catch(() => ({}))) || {}
  const config = getShieldConfig(event)
  const existing = await listVirtualPatches()

  let targetRuleKey = String(body?.ruleKey || '').trim()
  let matchedTemplate: any = null

  if (targetRuleKey) {
    matchedTemplate =
      existing.find((r: any) => r.ruleKey === targetRuleKey) ||
      CURATED_VIRTUAL_PATCH_TEMPLATES.find((t) => t.ruleKey === targetRuleKey) ||
      null
  }

  if (!matchedTemplate) {
    const match = matchVirtualPatchForIntrusion(
      {
        method: body?.method,
        path: body?.path,
        category: body?.category,
        cveId: body?.cveId,
        payload: body?.payload
      },
      existing
    )
    if (!match.supported) {
      throw createError({
        statusCode: 400,
        statusMessage: match.reasonZh || '此入侵類型不適用 Nginx HTTP 虛擬補丁。'
      })
    }
    matchedTemplate = match.rule
    targetRuleKey = match.ruleKey
  }

  if (!matchedTemplate) {
    // Generate a safe virtual patch draft for a custom CVE/intrusion if none existed
    const draft = await generateVirtualPatchDraft(
      {
        cveId: String(body?.cveId || 'CUSTOM-ALERT').trim(),
        ecosystem: String(body?.ecosystem || 'OTHER').toUpperCase(),
        title: String(body?.category || body?.path || 'Red Alert Virtual Patch'),
        severity: 'CRITICAL',
        descriptionZh: String(body?.category || '')
      },
      {
        difyApiUrl: config.difyApiUrl,
        difyApiKey: config.difyApiKey,
        difyMode: config.difyMode
      }
    )
    matchedTemplate = draft
    targetRuleKey = draft.ruleKey
  }

  // Ensure rule exists in DB / local store, then approve as ACTIVE & sync all 3 Nginx files
  const alreadySaved = existing.find((r: any) => r.ruleKey === targetRuleKey)
  if (!alreadySaved) {
    await upsertVirtualPatchRule({
      ...matchedTemplate,
      status: 'DRAFT',
      aiProvider: matchedTemplate.aiProvider || 'curated-verified-template'
    })
  }

  const activated = await setVirtualPatchStatus(targetRuleKey, 'ACTIVE', 'node0-red-alert')
  if (!activated) {
    throw createError({ statusCode: 500, statusMessage: '無法啟用虛擬補丁規則。' })
  }

  const store = getShieldStore()
  const auditEntry = store.appendAudit({
    decision: 'DENY',
    risk: activated.item.severity || 'CRITICAL',
    ruleId: 'node0_red_alert_vpatch_activated',
    tool: 'node0-red-alert',
    action: `Red Alert direct virtual patch: ${activated.item.cveId} (${activated.item.nginxSnippet})`,
    outcome: 'VIRTUAL_PATCH_ACTIVE',
    node0Approved: true,
    note: '0 號節點於紅色警報畫面一鍵直接開啟專屬 Nginx 虛擬補丁並同步分流檔'
  })
  await persistAuditToDb(auditEntry).catch(() => {})

  return {
    ok: true,
    ...activated
  }
})
