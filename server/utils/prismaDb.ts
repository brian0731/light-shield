/**
 * Prisma MySQL Persistence & Vulnerability Intelligence Layer
 * - Activates automatically when DATABASE_URL is configured in .env / process.env.
 * - Falls back gracefully to local JSON (`data/vuln-intel.json` + `ShieldStore`) when DB is unset or unreachable,
 *   so Light Shield NEVER crashes or loses protection during maintenance.
 */

import fs from 'node:fs'
import path from 'node:path'
import { CURATED_VULN_INTEL } from './cveCatalog.mjs'
import {
  evaluateAllCvesAgainstHostStack,
  normalizeHostStackInput
} from './hostFingerprintEngine.mjs'
import {
  buildPatchTriTransparent,
  compileVirtualPatchNginx,
  syncNginxVirtualPatchesFile
} from './virtualPatchEngine.mjs'
import { getShieldConfig } from './runtimeConfig'

let prismaClientPromise: Promise<any | null> | null = null
let cachedDbUrl = ''
let lastDbError = ''
let lastDbConnected = false

const LOCAL_INTEL_FILE = path.resolve(process.cwd(), 'data', 'vuln-intel.json')
const LOCAL_VPATCH_FILE = path.resolve(process.cwd(), 'data', 'virtual-patches.json')
const LOCAL_HOST_PROFILE_FILE = path.resolve(process.cwd(), 'data', 'host-fingerprint.json')

function readLocalVirtualPatches(): any[] {
  try {
    if (fs.existsSync(LOCAL_VPATCH_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(LOCAL_VPATCH_FILE, 'utf8'))
      if (Array.isArray(parsed)) return parsed
    }
  } catch {
    // ignore corrupt fallback file
  }
  return []
}

function writeLocalVirtualPatches(items: any[]) {
  try {
    fs.mkdirSync(path.dirname(LOCAL_VPATCH_FILE), { recursive: true })
    fs.writeFileSync(LOCAL_VPATCH_FILE, JSON.stringify(items, null, 2), 'utf8')
  } catch {
    // non-fatal
  }
}

function readLocalIntel(): any[] {
  try {
    if (fs.existsSync(LOCAL_INTEL_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(LOCAL_INTEL_FILE, 'utf8'))
      if (Array.isArray(parsed)) return parsed
    }
  } catch {
    // ignore corrupt fallback file
  }
  return []
}

function writeLocalIntel(items: any[]) {
  try {
    fs.mkdirSync(path.dirname(LOCAL_INTEL_FILE), { recursive: true })
    fs.writeFileSync(LOCAL_INTEL_FILE, JSON.stringify(items, null, 2), 'utf8')
  } catch {
    // non-fatal
  }
}

export async function getPrismaClient(): Promise<any | null> {
  const cfg = getShieldConfig()
  const dbUrl = cfg.databaseUrl || ''
  if (!dbUrl) {
    lastDbConnected = false
    lastDbError = ''
    return null
  }

  if (prismaClientPromise && cachedDbUrl === dbUrl) {
    return prismaClientPromise
  }

  cachedDbUrl = dbUrl
  prismaClientPromise = (async () => {
    try {
      const mod: any = await import('@prisma/client')
      const PrismaClientCtor = mod.PrismaClient || mod.default?.PrismaClient
      if (!PrismaClientCtor) {
        throw new Error('PrismaClient export not found; run `npx prisma generate`.')
      }
      const client = new PrismaClientCtor({
        datasources: { db: { url: dbUrl } }
      })
      await client.$connect()
      lastDbConnected = true
      lastDbError = ''
      return client
    } catch (err: any) {
      lastDbConnected = false
      lastDbError = err?.message || 'MySQL Prisma 連線失敗'
      prismaClientPromise = null
      return null
    }
  })()

  return prismaClientPromise
}

export async function getDatabaseStatus() {
  const cfg = getShieldConfig()
  const configured = Boolean(cfg.databaseUrl)
  if (!configured) {
    return {
      configured: false,
      connected: false,
      provider: 'local-json-fallback',
      error: '',
      counts: {
        events: 0,
        blocks: 0,
        intel: readLocalIntel().length,
        reports: 0
      }
    }
  }

  const prisma = await getPrismaClient()
  if (!prisma) {
    return {
      configured: true,
      connected: false,
      provider: 'mysql-prisma-fallback',
      error: lastDbError,
      counts: {
        events: 0,
        blocks: 0,
        intel: readLocalIntel().length,
        reports: 0
      }
    }
  }

  try {
    const [events, blocks, intel, reports] = await Promise.all([
      prisma.securityEvent.count(),
      prisma.ipBlockRecord.count(),
      prisma.vulnerabilityIntel.count(),
      prisma.dailyReportRecord.count()
    ])
    lastDbConnected = true
    lastDbError = ''
    return {
      configured: true,
      connected: true,
      provider: 'mysql-prisma',
      error: '',
      counts: { events, blocks, intel, reports }
    }
  } catch (err: any) {
    lastDbConnected = false
    lastDbError = err?.message || '資料表尚未建立（請執行 npx prisma db push）'
    return {
      configured: true,
      connected: false,
      provider: 'mysql-prisma-fallback',
      error: lastDbError,
      counts: {
        events: 0,
        blocks: 0,
        intel: readLocalIntel().length,
        reports: 0
      }
    }
  }
}

export async function listActiveDefenseIntel() {
  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      return await prisma.vulnerabilityIntel.findMany({
        where: { enabled: true },
        orderBy: [{ detectionPattern: 'desc' }, { hitCount: 'desc' }, { publishedAt: 'desc' }],
        take: 150
      })
    } catch (err: any) {
      lastDbError = err?.message || lastDbError
    }
  }
  return readLocalIntel().filter((i) => i.enabled)
}

export async function listVulnerabilityIntel(ecosystem?: string) {
  const ecoFilter = ecosystem && ecosystem !== 'ALL' ? String(ecosystem).toUpperCase() : ''
  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      const rows = await prisma.vulnerabilityIntel.findMany({
        where: ecoFilter ? { ecosystem: ecoFilter } : undefined,
        orderBy: [{ enabled: 'desc' }, { hitCount: 'desc' }, { publishedAt: 'desc' }, { updatedAt: 'desc' }],
        take: 1000
      })
      return rows
    } catch (err: any) {
      lastDbError = err?.message || lastDbError
    }
  }
  const local = readLocalIntel()
  return ecoFilter ? local.filter((i) => String(i.ecosystem).toUpperCase() === ecoFilter) : local
}

export async function queryVulnerabilityIntel({
  ecosystem = 'ALL',
  severity = 'ALL',
  search = '',
  page = 1,
  pageSize = 100
}: {
  ecosystem?: string
  severity?: string
  search?: string
  page?: number
  pageSize?: number
} = {}) {
  const ecoFilter = ecosystem && ecosystem !== 'ALL' ? String(ecosystem).toUpperCase() : ''
  const sevFilter = severity && severity !== 'ALL' ? String(severity).toUpperCase() : ''
  const q = String(search || '').trim()
  const safePageSize = Math.min(Math.max(10, Number(pageSize) || 100), 200)
  const requestedPage = Math.max(1, Math.floor(Number(page) || 1))

  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      const where: any = {}
      if (ecoFilter) where.ecosystem = ecoFilter
      if (sevFilter) where.severity = sevFilter
      if (q) {
        where.OR = [
          { cveId: { contains: q } },
          { title: { contains: q } },
          { descriptionZh: { contains: q } },
          { affectedVersions: { contains: q } },
          { detectionPattern: { contains: q } },
          { remediationZh: { contains: q } },
          { ecosystem: { contains: q.toUpperCase() } }
        ]
      }

      const [
        totalFiltered,
        totalAll,
        nodejsCount,
        mysqlCount,
        phpCount,
        nginxCount,
        activePatternCount,
        hitAgg
      ] = await Promise.all([
        prisma.vulnerabilityIntel.count({ where }),
        prisma.vulnerabilityIntel.count(),
        prisma.vulnerabilityIntel.count({ where: { ecosystem: 'NODEJS' } }),
        prisma.vulnerabilityIntel.count({ where: { ecosystem: 'MYSQL' } }),
        prisma.vulnerabilityIntel.count({ where: { ecosystem: 'PHP' } }),
        prisma.vulnerabilityIntel.count({ where: { ecosystem: 'NGINX' } }),
        prisma.vulnerabilityIntel.count({
          where: { enabled: true, NOT: { detectionPattern: '' } }
        }),
        prisma.vulnerabilityIntel.aggregate({ _sum: { hitCount: true } })
      ])

      const totalPages = Math.max(1, Math.ceil(totalFiltered / safePageSize))
      const safePage = Math.min(requestedPage, totalPages)

      const items = await prisma.vulnerabilityIntel.findMany({
        where,
        orderBy: [
          { enabled: 'desc' },
          { hitCount: 'desc' },
          { publishedAt: 'desc' },
          { id: 'desc' }
        ],
        skip: (safePage - 1) * safePageSize,
        take: safePageSize
      })

      return {
        items,
        pagination: {
          page: safePage,
          pageSize: safePageSize,
          totalFiltered,
          totalPages
        },
        stats: {
          total: totalAll,
          nodejs: nodejsCount,
          mysql: mysqlCount,
          php: phpCount,
          nginx: nginxCount,
          activePatternCount,
          totalHits: Number(hitAgg?._sum?.hitCount || 0)
        }
      }
    } catch (err: any) {
      lastDbError = err?.message || lastDbError
    }
  }

  // Local JSON fallback with full search & 100/page pagination
  const allItems = readLocalIntel()
  const qLow = q.toLowerCase()
  const filtered = allItems.filter((item) => {
    if (ecoFilter && String(item.ecosystem || '').toUpperCase() !== ecoFilter) return false
    if (sevFilter && String(item.severity || '').toUpperCase() !== sevFilter) return false
    if (qLow) {
      const hay = [
        item.cveId,
        item.title,
        item.descriptionZh,
        item.affectedVersions,
        item.detectionPattern,
        item.remediationZh,
        item.ecosystem
      ]
        .join(' ')
        .toLowerCase()
      if (!hay.includes(qLow)) return false
    }
    return true
  })

  const totalFiltered = filtered.length
  const totalPages = Math.max(1, Math.ceil(totalFiltered / safePageSize))
  const safePage = Math.min(requestedPage, totalPages)
  const items = filtered.slice((safePage - 1) * safePageSize, safePage * safePageSize)

  return {
    items,
    pagination: {
      page: safePage,
      pageSize: safePageSize,
      totalFiltered,
      totalPages
    },
    stats: {
      total: allItems.length,
      nodejs: allItems.filter((i) => i.ecosystem === 'NODEJS').length,
      mysql: allItems.filter((i) => i.ecosystem === 'MYSQL').length,
      php: allItems.filter((i) => i.ecosystem === 'PHP').length,
      nginx: allItems.filter((i) => i.ecosystem === 'NGINX').length,
      activePatternCount: allItems.filter((i) => i.enabled && i.detectionPattern).length,
      totalHits: allItems.reduce((sum, i) => sum + Number(i.hitCount || 0), 0)
    }
  }
}

export async function upsertVulnerabilityIntel(item: any) {
  const clean = {
    cveId: String(item.cveId || '').trim().slice(0, 64),
    ecosystem: String(item.ecosystem || 'OTHER').trim().toUpperCase().slice(0, 32),
    title: String(item.title || item.cveId || 'Untitled CVE').trim().slice(0, 255),
    severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(String(item.severity || '').toUpperCase())
      ? String(item.severity).toUpperCase()
      : 'HIGH',
    cvssScore: item.cvssScore !== undefined && item.cvssScore !== null && item.cvssScore !== ''
      ? Number(item.cvssScore)
      : null,
    affectedVersions: String(item.affectedVersions || '').slice(0, 255),
    descriptionZh: String(item.descriptionZh || ''),
    detectionPattern: String(item.detectionPattern || '').slice(0, 512),
    remediationZh: String(item.remediationZh || ''),
    aiDefenseNoteZh: String(item.aiDefenseNoteZh || ''),
    sourceUrl: String(item.sourceUrl || '').slice(0, 512),
    publishedAt: item.publishedAt ? new Date(item.publishedAt) : null,
    enabled: item.enabled !== undefined ? Boolean(item.enabled) : true
  }

  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      const saved = await prisma.vulnerabilityIntel.upsert({
        where: { cveId: clean.cveId },
        update: {
          ecosystem: clean.ecosystem,
          title: clean.title,
          severity: clean.severity,
          cvssScore: clean.cvssScore,
          affectedVersions: clean.affectedVersions,
          descriptionZh: clean.descriptionZh,
          ...(clean.detectionPattern ? { detectionPattern: clean.detectionPattern } : {}),
          remediationZh: clean.remediationZh,
          aiDefenseNoteZh: clean.aiDefenseNoteZh,
          sourceUrl: clean.sourceUrl,
          publishedAt: clean.publishedAt,
          enabled: clean.enabled
        },
        create: clean
      })
      return { storage: 'mysql-prisma', item: saved }
    } catch (err: any) {
      lastDbError = err?.message || lastDbError
    }
  }

  // Local JSON fallback
  const local = readLocalIntel()
  const idx = local.findIndex((x) => x.cveId === clean.cveId)
  const rec = {
    id: idx >= 0 ? local[idx].id : Date.now() + Math.floor(Math.random() * 1000),
    ...clean,
    publishedAt: clean.publishedAt ? clean.publishedAt.toISOString() : null,
    hitCount: idx >= 0 ? local[idx].hitCount || 0 : 0,
    lastHitAt: idx >= 0 ? local[idx].lastHitAt || null : null,
    updatedAt: new Date().toISOString()
  }
  if (idx >= 0) local[idx] = rec
  else local.unshift(rec)
  writeLocalIntel(local)
  return { storage: 'local-json-fallback', item: rec }
}

export async function toggleVulnerabilityIntel(cveId: string, enabled: boolean) {
  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      return await prisma.vulnerabilityIntel.update({
        where: { cveId },
        data: { enabled: Boolean(enabled) }
      })
    } catch {
      // fall through
    }
  }
  const local = readLocalIntel()
  const target = local.find((x) => x.cveId === cveId)
  if (!target) return null
  target.enabled = Boolean(enabled)
  target.updatedAt = new Date().toISOString()
  writeLocalIntel(local)
  return target
}

export async function deleteVulnerabilityIntel(cveId: string) {
  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      await prisma.vulnerabilityIntel.delete({ where: { cveId } })
      return true
    } catch {
      // fall through
    }
  }
  const local = readLocalIntel()
  const next = local.filter((x) => x.cveId !== cveId)
  if (next.length === local.length) return false
  writeLocalIntel(next)
  return true
}

export async function seedCuratedVulnerabilityIntel() {
  let savedCount = 0
  let storage = 'local-json-fallback'
  for (const item of CURATED_VULN_INTEL) {
    const res = await upsertVulnerabilityIntel(item)
    storage = res.storage
    savedCount++
  }
  return { savedCount, storage }
}

export async function recordCveHits(cveIds: string[]) {
  if (!cveIds.length) return
  const now = new Date()
  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      await Promise.all(
        cveIds.map((cveId) =>
          prisma.vulnerabilityIntel
            .update({
              where: { cveId },
              data: { hitCount: { increment: 1 }, lastHitAt: now }
            })
            .catch(() => {})
        )
      )
      return
    } catch {
      // fallback
    }
  }
  const local = readLocalIntel()
  let changed = false
  for (const item of local) {
    if (cveIds.includes(item.cveId)) {
      item.hitCount = (item.hitCount || 0) + 1
      item.lastHitAt = now.toISOString()
      changed = true
    }
  }
  if (changed) writeLocalIntel(local)
}

export async function persistSecurityEventToDb(record: any, geo?: any) {
  const prisma = await getPrismaClient()
  if (!prisma) return false
  try {
    const matchedRuleIds = (record.matchedRules || []).map((r: any) => r.id).join(',').slice(0, 255)
    const matchedCveIds = (record.matchedCves || []).map((c: any) => c.cveId).join(',').slice(0, 255)
    const category =
      record.matchedCves?.[0]?.category ||
      record.matchedRules?.[0]?.category ||
      record.aiAnalysis?.attackType ||
      '一般流量'

    const baseCreate = {
      eventId: String(record.id),
      timestamp: record.timestamp ? new Date(record.timestamp) : new Date(),
      ip: String(record.ip || '0.0.0.0').slice(0, 64),
      method: String(record.method || 'GET').slice(0, 16),
      path: String(record.path || '/').slice(0, 512),
      userAgent: String(record.userAgent || '').slice(0, 512),
      payload: String(record.payload || ''),
      source: String(record.source || 'http').slice(0, 64),
      isTest: Boolean(record.isTest),
      severity: String(record.severity || 'LOW').slice(0, 16),
      decision: String(record.decision || 'ALLOW').slice(0, 16),
      hybridAction: String(record.hybridAction || 'ALLOW').slice(0, 32),
      category: String(category).slice(0, 128),
      matchedRuleIds,
      matchedCveIds,
      reasonZh: String(record.reasonZh || ''),
      geoCountry: String(geo?.country || '').slice(0, 64),
      geoCity: String(geo?.city || '').slice(0, 64),
      geoLat: typeof geo?.lat === 'number' ? geo.lat : null,
      geoLon: typeof geo?.lon === 'number' ? geo.lon : null,
      geoIsp: String(geo?.isp || '').slice(0, 128),
      aiProvider: String(record.aiAnalysis?.provider || '').slice(0, 64),
      aiConnected: Boolean(record.aiAnalysis?.connected),
      aiSummaryZh: String(record.aiAnalysis?.aiSummaryZh || ''),
      aiRecommendedAction: String(record.aiAnalysis?.recommendedAction || '').slice(0, 64),
      remediationZh: String(record.aiAnalysis?.remediationZh || ''),
      triTransparentJson: JSON.stringify(record.triTransparent || {})
    }

    try {
      await prisma.securityEvent.upsert({
        where: { eventId: String(record.id) },
        update: {},
        create: {
          ...baseCreate,
          manifoldScore: Number(record.manifold5d?.totalScore || 0),
          manifoldJson: record.manifold5d ? JSON.stringify(record.manifold5d) : ''
        }
      })
    } catch {
      // Graceful fallback if DB schema has not yet run `npx prisma db push` for Phase 2 columns
      await prisma.securityEvent.upsert({
        where: { eventId: String(record.id) },
        update: {},
        create: baseCreate
      })
    }
    return true
  } catch {
    return false
  }
}

export async function persistBlockToDb(blockInfo: any, geoLabel = '') {
  const prisma = await getPrismaClient()
  if (!prisma || !blockInfo?.ip) return false
  try {
    await prisma.ipBlockRecord.updateMany({
      where: { ip: String(blockInfo.ip), status: 'ACTIVE' },
      data: { status: 'SUPERSEDED', endedAt: new Date(), endReason: 'REPLACED' }
    })
    await prisma.ipBlockRecord.create({
      data: {
        ip: String(blockInfo.ip).slice(0, 64),
        reasonZh: String(blockInfo.reasonZh || ''),
        actor: String(blockInfo.actor || 'shield-auto').slice(0, 64),
        isTest: Boolean(blockInfo.isTest),
        permanent: Boolean(blockInfo.permanent),
        durationMinutes: blockInfo.durationMinutes ?? null,
        status: 'ACTIVE',
        blockedAt: blockInfo.blockedAt ? new Date(blockInfo.blockedAt) : new Date(),
        expiresAt: blockInfo.expiresAt ? new Date(blockInfo.expiresAt) : null,
        geoLabel: String(geoLabel || '').slice(0, 128)
      }
    })
    return true
  } catch {
    return false
  }
}

export async function persistUnblockToDb(ip: string, endedBy = 'node0-human') {
  const prisma = await getPrismaClient()
  if (!prisma) return false
  try {
    await prisma.ipBlockRecord.updateMany({
      where: { ip: String(ip), status: 'ACTIVE' },
      data: {
        status: 'UNBLOCKED',
        endedAt: new Date(),
        endReason: 'MANUAL_UNBLOCK',
        endedBy: String(endedBy).slice(0, 64)
      }
    })
    return true
  } catch {
    return false
  }
}

export async function persistApprovalToDb(item: any) {
  const prisma = await getPrismaClient()
  if (!prisma || !item?.id) return false
  try {
    await prisma.node0Approval.upsert({
      where: { approvalId: String(item.id) },
      update: {
        status: String(item.status || 'PENDING').slice(0, 24),
        node0Note: String(item.node0Note || ''),
        resolvedAt: item.resolvedAt ? new Date(item.resolvedAt) : null
      },
      create: {
        approvalId: String(item.id),
        eventId: String(item.eventId || ''),
        ip: String(item.ip || '0.0.0.0').slice(0, 64),
        method: String(item.method || 'GET').slice(0, 16),
        path: String(item.path || '/').slice(0, 512),
        severity: String(item.severity || 'MEDIUM').slice(0, 16),
        status: String(item.status || 'PENDING').slice(0, 24),
        isTest: Boolean(item.isTest),
        reasonZh: String(item.reasonZh || ''),
        aiSummaryZh: String(item.aiAnalysis?.aiSummaryZh || ''),
        node0Note: String(item.node0Note || ''),
        createdAt: item.createdAt ? new Date(item.createdAt) : new Date(),
        resolvedAt: item.resolvedAt ? new Date(item.resolvedAt) : null
      }
    })
    return true
  } catch {
    return false
  }
}

export async function persistAuditToDb(entry: any) {
  const prisma = await getPrismaClient()
  if (!prisma || !entry?.entry_hash) return false
  try {
    await prisma.auditLogEntry.upsert({
      where: { entryHash: String(entry.entry_hash) },
      update: {},
      create: {
        timestamp: entry.timestamp ? new Date(entry.timestamp) : new Date(),
        prevHash: String(entry.prev_hash || 'GENESIS').slice(0, 64),
        entryHash: String(entry.entry_hash).slice(0, 64),
        decision: String(entry.decision || 'ALLOW').slice(0, 16),
        risk: String(entry.risk || 'LOW').slice(0, 16),
        ruleId: String(entry.rule_id || 'unknown').slice(0, 64),
        tool: String(entry.tool || 'light-shield').slice(0, 64),
        action: String(entry.action || '').slice(0, 512),
        outcome: String(entry.outcome || '').slice(0, 64),
        node0Approved: typeof entry.node0_approved === 'boolean' ? entry.node0_approved : null,
        note: String(entry.note || '')
      }
    })
    return true
  } catch {
    return false
  }
}

export async function persistDailyReportToDb(result: any) {
  const prisma = await getPrismaClient()
  if (!prisma || !result?.date) return false
  try {
    const s = result.summary?.stats || {}
    await prisma.dailyReportRecord.upsert({
      where: { reportDate: String(result.date).slice(0, 16) },
      update: {
        difyConnected: Boolean(result.summary?.difyConnected),
        totalChecked: Number(s.totalChecked || 0),
        prodEventsCount: Number(s.prodEventsCount || 0),
        testEventsCount: Number(s.testEventsCount || 0),
        autoBlocked: Number(s.autoBlocked || 0),
        activeBlocks: Number(s.activeBlocks || 0),
        defenseMarkdown: String(result.defenseMarkdown || ''),
        lightProtocolMarkdown: String(result.lightProtocolMarkdown || ''),
        summaryJson: JSON.stringify(result.summary || {})
      },
      create: {
        reportDate: String(result.date).slice(0, 16),
        difyConnected: Boolean(result.summary?.difyConnected),
        totalChecked: Number(s.totalChecked || 0),
        prodEventsCount: Number(s.prodEventsCount || 0),
        testEventsCount: Number(s.testEventsCount || 0),
        autoBlocked: Number(s.autoBlocked || 0),
        activeBlocks: Number(s.activeBlocks || 0),
        defenseMarkdown: String(result.defenseMarkdown || ''),
        lightProtocolMarkdown: String(result.lightProtocolMarkdown || ''),
        summaryJson: JSON.stringify(result.summary || {})
      }
    })
    return true
  } catch {
    return false
  }
}

// ====== PHASE 1: VIRTUAL PATCHING REPOSITORY (MySQL Prisma + Local JSON Fallback) ======

function hydratePatchRow(row: any) {
  let triTransparent = null
  if (row?.triTransparent && typeof row.triTransparent === 'object') {
    triTransparent = row.triTransparent
  } else if (row?.triTransparentJson) {
    try {
      triTransparent = JSON.parse(row.triTransparentJson)
    } catch {
      triTransparent = null
    }
  }
  return {
    ...row,
    triTransparent: triTransparent || buildPatchTriTransparent(row)
  }
}

export async function listVirtualPatches() {
  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      const rows = await prisma.virtualPatchRule.findMany({
        orderBy: [{ status: 'asc' }, { updatedAt: 'desc' }],
        take: 200
      })
      return rows.map(hydratePatchRow)
    } catch (err: any) {
      lastDbError = err?.message || lastDbError
    }
  }
  return readLocalVirtualPatches().map(hydratePatchRow)
}

export async function upsertVirtualPatchRule(spec: any) {
  const compiled = compileVirtualPatchNginx(spec)
  if (!compiled.ok) {
    throw new Error(compiled.error || '虛擬補丁規則編譯失敗')
  }

  const ruleKey = String(
    spec.ruleKey || `vp-${String(spec.cveId || 'custom').toLowerCase().replace(/[^a-z0-9]+/g, '-')}`
  )
    .trim()
    .slice(0, 80)

  const tri = spec.triTransparent || buildPatchTriTransparent(spec)
  const clean = {
    ruleKey,
    cveId: String(spec.cveId || 'CUSTOM').trim().slice(0, 64),
    ecosystem: String(spec.ecosystem || 'OTHER').trim().toUpperCase().slice(0, 32),
    title: String(spec.title || ruleKey).trim().slice(0, 255),
    severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(String(spec.severity || '').toUpperCase())
      ? String(spec.severity).toUpperCase()
      : 'HIGH',
    status: ['DRAFT', 'ACTIVE', 'DISABLED'].includes(String(spec.status || '').toUpperCase())
      ? String(spec.status).toUpperCase()
      : 'DRAFT',
    matchTarget: compiled.normalizedTarget,
    headerName: compiled.headerName || '',
    matchRegex: compiled.safeRegex || '',
    layer1Pattern: String(spec.layer1Pattern || compiled.safeRegex || '').slice(0, 300),
    nginxSnippet: compiled.nginxSnippet,
    rationaleZh: String(spec.rationaleZh || ''),
    falsePositiveRisk: ['LOW', 'MEDIUM', 'HIGH'].includes(
      String(spec.falsePositiveRisk || '').toUpperCase()
    )
      ? String(spec.falsePositiveRisk).toUpperCase()
      : 'LOW',
    triTransparentJson: JSON.stringify(tri),
    aiProvider: String(spec.aiProvider || 'node0-manual').slice(0, 64)
  }

  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      const saved = await prisma.virtualPatchRule.upsert({
        where: { ruleKey: clean.ruleKey },
        update: {
          title: clean.title,
          severity: clean.severity,
          matchTarget: clean.matchTarget,
          headerName: clean.headerName,
          matchRegex: clean.matchRegex,
          layer1Pattern: clean.layer1Pattern,
          nginxSnippet: clean.nginxSnippet,
          rationaleZh: clean.rationaleZh,
          falsePositiveRisk: clean.falsePositiveRisk,
          triTransparentJson: clean.triTransparentJson,
          aiProvider: clean.aiProvider
        },
        create: clean
      })
      return { storage: 'mysql-prisma', item: hydratePatchRow(saved) }
    } catch (err: any) {
      lastDbError = err?.message || lastDbError
    }
  }

  const local = readLocalVirtualPatches()
  const idx = local.findIndex((r) => r.ruleKey === clean.ruleKey)
  const rec = {
    id: idx >= 0 ? local[idx].id : Date.now() + Math.floor(Math.random() * 1000),
    ...clean,
    status: idx >= 0 ? local[idx].status : clean.status,
    approvedBy: idx >= 0 ? local[idx].approvedBy || '' : '',
    approvedAt: idx >= 0 ? local[idx].approvedAt || null : null,
    hitCount: idx >= 0 ? local[idx].hitCount || 0 : 0,
    updatedAt: new Date().toISOString()
  }
  if (idx >= 0) local[idx] = rec
  else local.unshift(rec)
  writeLocalVirtualPatches(local)
  return { storage: 'local-json-fallback', item: hydratePatchRow(rec) }
}

export async function setVirtualPatchStatus(
  ruleKey: string,
  status: 'ACTIVE' | 'DISABLED' | 'DRAFT',
  approvedBy = ''
) {
  const now = new Date()
  const prisma = await getPrismaClient()
  let updated: any = null

  if (prisma) {
    try {
      updated = await prisma.virtualPatchRule.update({
        where: { ruleKey },
        data: {
          status,
          ...(status === 'ACTIVE' ? { approvedBy: approvedBy || 'node0-human', approvedAt: now } : {})
        }
      })
    } catch {
      // fall through to local
    }
  }

  if (!updated) {
    const local = readLocalVirtualPatches()
    const target = local.find((r) => r.ruleKey === ruleKey)
    if (!target) return null
    target.status = status
    if (status === 'ACTIVE') {
      target.approvedBy = approvedBy || 'node0-human'
      target.approvedAt = now.toISOString()
    }
    target.updatedAt = now.toISOString()
    writeLocalVirtualPatches(local)
    updated = target
  }

  const all = await listVirtualPatches()
  const nginxSync = syncNginxVirtualPatchesFile(all)
  return { item: hydratePatchRow(updated), nginxSync }
}

export async function deleteVirtualPatchRule(ruleKey: string) {
  const cleanKey = String(ruleKey || '').trim()
  if (!cleanKey) return null

  const prisma = await getPrismaClient()
  let deleted: any = null

  if (prisma) {
    try {
      deleted = await prisma.virtualPatchRule.delete({
        where: { ruleKey: cleanKey }
      })
    } catch {
      // fall through to local fallback
    }
  }

  const local = readLocalVirtualPatches()
  const idx = local.findIndex((r) => r.ruleKey === cleanKey)
  if (idx >= 0) {
    if (!deleted) deleted = local[idx]
    local.splice(idx, 1)
    writeLocalVirtualPatches(local)
  }

  if (!deleted) return null

  const all = await listVirtualPatches()
  const nginxSync = syncNginxVirtualPatchesFile(all)
  return { item: hydratePatchRow(deleted), nginxSync }
}

export async function rollbackAllVirtualPatches() {
  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      await prisma.virtualPatchRule.updateMany({
        where: { status: 'ACTIVE' },
        data: { status: 'DISABLED' }
      })
    } catch {
      // fall through
    }
  }
  const local = readLocalVirtualPatches()
  let localChanged = false
  for (const r of local) {
    if (r.status === 'ACTIVE') {
      r.status = 'DISABLED'
      r.updatedAt = new Date().toISOString()
      localChanged = true
    }
  }
  if (localChanged) writeLocalVirtualPatches(local)

  const all = await listVirtualPatches()
  const nginxSync = syncNginxVirtualPatchesFile(all)
  return { nginxSync }
}

export async function syncVirtualPatchesToNginx() {
  const all = await listVirtualPatches()
  return syncNginxVirtualPatchesFile(all)
}

// Lightweight 15-second cached reader for 1-year Attack Pulse Timeline analytics
let timelineDbCache: {
  fetchedAt: number
  rows: Array<{
    id: string
    timestamp: string
    hybridAction: string
    isTest: boolean
    ip: string
    severity: string
    geoCountry: string
    geoCity: string
    geoLat: number | null
    geoLon: number | null
    geoIsp: string
  }>
} = {
  fetchedAt: 0,
  rows: []
}

export async function queryTimelineEventsFromDb(days = 365) {
  const now = Date.now()
  if (now - timelineDbCache.fetchedAt < 15_000 && timelineDbCache.rows.length > 0) {
    return timelineDbCache.rows
  }
  const prisma = await getPrismaClient()
  if (!prisma) return []

  try {
    const since = new Date(now - Math.max(1, days) * 86_400_000)
    const raw = await prisma.securityEvent.findMany({
      where: { timestamp: { gte: since } },
      select: {
        eventId: true,
        timestamp: true,
        hybridAction: true,
        isTest: true,
        ip: true,
        severity: true,
        geoCountry: true,
        geoCity: true,
        geoLat: true,
        geoLon: true,
        geoIsp: true
      },
      orderBy: { timestamp: 'asc' },
      take: 50_000
    })
    const rows = raw.map((r: any) => ({
      id: String(r.eventId || ''),
      timestamp: r.timestamp instanceof Date ? r.timestamp.toISOString() : String(r.timestamp || ''),
      hybridAction: String(r.hybridAction || 'ALLOW'),
      isTest: Boolean(r.isTest),
      ip: String(r.ip || ''),
      severity: String(r.severity || 'LOW').toUpperCase(),
      geoCountry: String(r.geoCountry || ''),
      geoCity: String(r.geoCity || ''),
      geoLat: typeof r.geoLat === 'number' ? r.geoLat : null,
      geoLon: typeof r.geoLon === 'number' ? r.geoLon : null,
      geoIsp: String(r.geoIsp || '')
    }))
    timelineDbCache = { fetchedAt: now, rows }
    return rows
  } catch (err: any) {
    lastDbError = err?.message || lastDbError
    return []
  }
}

/**
 * Phase 2 · D5 Persistent Repeat-Offender Memory lookup (MySQL IpBlockRecord + 30d SecurityEvent,
 * falling back seamlessly to local ShieldStore history when DB is offline).
 */
export async function getIpOffenderHistory(ip: string, localStore?: any) {
  const cleanIp = String(ip || '').trim()
  if (!cleanIp) return { priorBlocksCount: 0, priorThreats30d: 0 }

  let localBlocks = 0
  let localThreats = 0
  if (localStore) {
    try {
      const st = localStore.loadState()
      if (st?.tempBlocks?.[cleanIp] && !st.tempBlocks[cleanIp].isTest) localBlocks++
      localBlocks += (st?.blockHistory || []).filter((b: any) => b?.ip === cleanIp && !b?.isTest).length
      const cutoff30d = Date.now() - 30 * 86_400_000
      localThreats = (st?.events || []).filter(
        (e: any) =>
          e?.ip === cleanIp &&
          !e?.isTest &&
          e?.hybridAction !== 'ALLOW' &&
          Date.parse(e?.timestamp || '') >= cutoff30d
      ).length
    } catch {
      // ignore local read issue
    }
  }

  const prisma = await getPrismaClient()
  if (!prisma) {
    return { priorBlocksCount: localBlocks, priorThreats30d: localThreats }
  }

  try {
    const since30d = new Date(Date.now() - 30 * 86_400_000)
    const [dbBlocks, dbThreats] = await Promise.all([
      prisma.ipBlockRecord.count({
        where: { ip: cleanIp, isTest: false }
      }),
      prisma.securityEvent.count({
        where: {
          ip: cleanIp,
          isTest: false,
          hybridAction: { not: 'ALLOW' },
          timestamp: { gte: since30d }
        }
      })
    ])
    return {
      priorBlocksCount: Math.max(dbBlocks, localBlocks),
      priorThreats30d: Math.max(dbThreats, localThreats)
    }
  } catch {
    return { priorBlocksCount: localBlocks, priorThreats30d: localThreats }
  }
}

function readLocalHostProfile() {
  try {
    if (fs.existsSync(LOCAL_HOST_PROFILE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(LOCAL_HOST_PROFILE_FILE, 'utf8'))
      if (parsed && typeof parsed === 'object') return normalizeHostStackInput(parsed)
    }
  } catch {
    // ignore corrupt fallback file
  }
  return null
}

function writeLocalHostProfile(profile: any) {
  try {
    fs.mkdirSync(path.dirname(LOCAL_HOST_PROFILE_FILE), { recursive: true })
    fs.writeFileSync(LOCAL_HOST_PROFILE_FILE, JSON.stringify(profile, null, 2), 'utf8')
  } catch {
    // non-fatal
  }
}

/**
 * Phase 4 · Load saved HostAssetProfile (MySQL Prisma first, graceful fallback to local JSON).
 */
export async function getHostAssetProfile(hostKey = 'primary-host') {
  const prisma = await getPrismaClient()
  if (prisma?.hostAssetProfile) {
    try {
      const row = await prisma.hostAssetProfile.findUnique({ where: { hostKey } })
      if (row) {
        let phpVersions: string[] = []
        try {
          const parsed = JSON.parse(row.phpVersionsJson || '[]')
          if (Array.isArray(parsed)) phpVersions = parsed
        } catch {
          // ignore
        }
        return normalizeHostStackInput({
          hostKey: row.hostKey,
          hostname: row.hostname,
          osRelease: row.osRelease,
          nodeVersion: row.nodeVersion,
          phpVersion: row.phpVersion,
          phpVersions,
          mysqlVersion: row.mysqlVersion,
          nginxVersion: row.nginxVersion,
          source: row.source,
          collectedAt: row.collectedAt
        })
      }
    } catch {
      // graceful fallback if HostAssetProfile table hasn't been pushed yet
    }
  }
  return readLocalHostProfile()
}

/**
 * Phase 4 · Save HostAssetProfile to MySQL Prisma + local JSON mirror.
 */
export async function saveHostAssetProfile(input: any) {
  const normalized = normalizeHostStackInput(input)
  writeLocalHostProfile(normalized)

  const prisma = await getPrismaClient()
  if (prisma?.hostAssetProfile) {
    try {
      await prisma.hostAssetProfile.upsert({
        where: { hostKey: normalized.hostKey },
        update: {
          hostname: normalized.hostname,
          osRelease: normalized.osRelease,
          nodeVersion: normalized.nodeVersion,
          phpVersion: normalized.phpVersion,
          phpVersionsJson: JSON.stringify(normalized.phpVersions),
          mysqlVersion: normalized.mysqlVersion,
          nginxVersion: normalized.nginxVersion,
          source: normalized.source,
          collectedAt: new Date(normalized.collectedAt)
        },
        create: {
          hostKey: normalized.hostKey,
          hostname: normalized.hostname,
          osRelease: normalized.osRelease,
          nodeVersion: normalized.nodeVersion,
          phpVersion: normalized.phpVersion,
          phpVersionsJson: JSON.stringify(normalized.phpVersions),
          mysqlVersion: normalized.mysqlVersion,
          nginxVersion: normalized.nginxVersion,
          source: normalized.source,
          collectedAt: new Date(normalized.collectedAt)
        }
      })
      return { storage: 'mysql-prisma', profile: normalized }
    } catch {
      // table not migrated yet; local JSON mirror already saved
    }
  }
  return { storage: 'local-json-fallback', profile: normalized }
}

/**
 * Phase 4 · Query all stored CVEs and annotate/sort/filter against HostAssetProfile.
 */
export async function queryVulnerabilityIntelWithHostMatch({
  ecosystem = 'ALL',
  severity = 'ALL',
  search = '',
  onlyAffected = false,
  page = 1,
  pageSize = 100,
  hostProfile = null as any
} = {}) {
  const profile = hostProfile !== undefined && hostProfile !== null ? hostProfile : await getHostAssetProfile()
  const safePageSize = Math.min(Math.max(10, Number(pageSize) || 100), 200)
  const requestedPage = Math.max(1, Number(page) || 1)
  const ecoFilter = ecosystem && ecosystem !== 'ALL' ? String(ecosystem).toUpperCase() : ''
  const sevFilter = severity && severity !== 'ALL' ? String(severity).toUpperCase() : ''
  const q = String(search || '').trim().toLowerCase()

  let allItems: any[] = []
  const prisma = await getPrismaClient()
  if (prisma) {
    try {
      allItems = await prisma.vulnerabilityIntel.findMany({
        orderBy: [
          { enabled: 'desc' },
          { hitCount: 'desc' },
          { publishedAt: 'desc' },
          { id: 'desc' }
        ],
        take: 10_000
      })
    } catch (err: any) {
      lastDbError = err?.message || lastDbError
      allItems = readLocalIntel()
    }
  } else {
    allItems = readLocalIntel()
  }

  const evaluated = evaluateAllCvesAgainstHostStack(allItems, profile)
  const stats = {
    total: allItems.length,
    nodejs: allItems.filter((i: any) => i.ecosystem === 'NODEJS').length,
    mysql: allItems.filter((i: any) => i.ecosystem === 'MYSQL').length,
    php: allItems.filter((i: any) => i.ecosystem === 'PHP').length,
    nginx: allItems.filter((i: any) => i.ecosystem === 'NGINX').length,
    activePatternCount: allItems.filter((i: any) => i.enabled && i.detectionPattern).length,
    totalHits: allItems.reduce((sum: number, i: any) => sum + Number(i.hitCount || 0), 0)
  }

  const filtered = evaluated.items.filter((item: any) => {
    if (onlyAffected && item.hostMatch?.status !== 'AFFECTED') return false
    if (ecoFilter && String(item.ecosystem || '').toUpperCase() !== ecoFilter) return false
    if (sevFilter && String(item.severity || '').toUpperCase() !== sevFilter) return false
    if (q) {
      const hay = [
        item.cveId,
        item.title,
        item.descriptionZh,
        item.affectedVersions,
        item.detectionPattern,
        item.remediationZh,
        item.ecosystem,
        item.hostMatch?.matchedHostVersion || '',
        item.hostMatch?.reasonZh || ''
      ]
        .join(' ')
        .toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })

  const totalFiltered = filtered.length
  const totalPages = Math.max(1, Math.ceil(totalFiltered / safePageSize))
  const safePage = Math.min(requestedPage, totalPages)
  const items = filtered.slice((safePage - 1) * safePageSize, safePage * safePageSize)

  return {
    items,
    pagination: {
      page: safePage,
      pageSize: safePageSize,
      totalFiltered,
      totalPages
    },
    stats,
    hostProfile: profile,
    hostImpact: evaluated.summary
  }
}
