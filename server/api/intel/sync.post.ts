import { createError, getRequestHeader } from 'h3'
import { countNvdSyncSteps, fetchLatestNvdCves } from '../../utils/cveCatalog.mjs'
import { getIntelSyncStatus, updateIntelSyncStatus } from '../../utils/intelSyncState'
import {
  seedCuratedVulnerabilityIntel,
  upsertVulnerabilityIntel
} from '../../utils/prismaDb'
import { getShieldConfig } from '../../utils/runtimeConfig'

const DEFAULT_ECOSYSTEMS = ['NODEJS', 'MYSQL', 'PHP', 'NGINX']

export default defineEventHandler(async (event) => {
  const config = getShieldConfig(event)
  const suppliedSecret = getRequestHeader(event, 'x-cron-secret')
  if (suppliedSecret !== undefined && suppliedSecret !== config.cronSecret) {
    throw createError({ statusCode: 401, statusMessage: 'Invalid x-cron-secret' })
  }

  const body = (await readBody(event).catch(() => ({}))) || {}
  const mode = String(body?.mode || 'curated').toLowerCase()
  const days = Math.min(Math.max(1, Number(body?.days || 365)), 730)
  const ecosystems =
    Array.isArray(body?.ecosystems) && body.ecosystems.length > 0
      ? body.ecosystems.map((e: any) => String(e).toUpperCase())
      : DEFAULT_ECOSYSTEMS
  const wait = Boolean(body?.wait)

  if (mode === 'curated') {
    const seeded = await seedCuratedVulnerabilityIntel()
    return {
      ok: true,
      mode: 'curated',
      ...seeded,
      errors: [],
      syncStatus: getIntelSyncStatus()
    }
  }

  // NVD 1-year sync (or custom days)
  const current = getIntelSyncStatus()
  if (current.running) {
    return {
      ok: true,
      alreadyRunning: true,
      mode: 'nvd',
      syncStatus: current
    }
  }

  updateIntelSyncStatus({
    running: true,
    mode: 'nvd',
    days,
    ecosystems,
    currentEcosystem: ecosystems[0] || '',
    completedSteps: 0,
    totalSteps: countNvdSyncSteps(ecosystems, days),
    savedCount: 0,
    startedAt: new Date().toISOString(),
    finishedAt: null,
    errors: []
  })

  const runJob = async () => {
    let savedCount = 0
    let storage = 'local-json-fallback'
    try {
      // Ensure curated high-impact Node.js/MySQL/PHP/Nginx active defense rules exist too
      const seeded = await seedCuratedVulnerabilityIntel()
      savedCount += seeded.savedCount
      storage = seeded.storage
      updateIntelSyncStatus({ savedCount, storage })

      const { errors } = await fetchLatestNvdCves({
        ecosystems,
        days,
        perPage: 100,
        maxPerWindow: 400,
        apiKey: config.nvdApiKey || '',
        onBatch: async (batchItems: any[]) => {
          for (const item of batchItems) {
            const res = await upsertVulnerabilityIntel(item)
            storage = res.storage
            savedCount++
          }
          updateIntelSyncStatus({ savedCount, storage })
        },
        onProgress: (p: any) => {
          updateIntelSyncStatus({
            currentEcosystem: p.ecosystem,
            completedSteps: p.completedSteps,
            totalSteps: p.totalSteps
          })
        }
      })

      updateIntelSyncStatus({
        running: false,
        savedCount,
        storage,
        finishedAt: new Date().toISOString(),
        errors: errors.slice(0, 12)
      })
    } catch (err: any) {
      updateIntelSyncStatus({
        running: false,
        finishedAt: new Date().toISOString(),
        errors: [err?.message || 'NVD sync failed']
      })
    }
  }

  if (wait) {
    await runJob()
    const finalStatus = getIntelSyncStatus()
    return {
      ok: true,
      mode: 'nvd',
      savedCount: finalStatus.savedCount,
      storage: finalStatus.storage,
      errors: finalStatus.errors,
      syncStatus: finalStatus
    }
  }

  // Run in background so browser / reverse proxy never hits 504 timeout
  void runJob()
  return {
    ok: true,
    started: true,
    mode: 'nvd',
    days,
    ecosystems,
    syncStatus: getIntelSyncStatus()
  }
})
