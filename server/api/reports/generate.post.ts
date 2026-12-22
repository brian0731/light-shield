import { createError, getRequestHeader } from 'h3'
import { getShieldStore } from '../../utils/getStore'
import { persistAuditToDb, persistDailyReportToDb } from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'
import { generateDualDailyReports } from '../../utils/reportBuilder.mjs'

export default defineEventHandler(async (event) => {
  const config = getShieldConfig(event)
  const suppliedSecret = getRequestHeader(event, 'x-cron-secret')

  // If invoked via external cron with x-cron-secret header, verify it strictly
  if (suppliedSecret !== undefined && suppliedSecret !== config.cronSecret) {
    throw createError({ statusCode: 401, statusMessage: 'Invalid x-cron-secret' })
  }

  const body = (await readBody(event).catch(() => ({}))) || {}
  const store = getShieldStore()
  const result = generateDualDailyReports(store, {
    date: body?.date,
    difyConfigured: Boolean(config.difyApiUrl && config.difyApiKey)
  })

  const auditEntry = store.appendAudit({
    decision: 'ALLOW',
    risk: 'LOW',
    ruleId: 'daily_dual_report',
    tool: suppliedSecret ? 'aapanel-cron' : 'node0-dashboard',
    action: `Generate daily dual reports (${result.date})`,
    outcome: 'REPORTS_GENERATED',
    node0Approved: true,
    note: '已產出每日防護報告與光之協定報告'
  })

  await Promise.all([
    persistDailyReportToDb(result),
    persistAuditToDb(auditEntry)
  ]).catch(() => {})

  return result
})
