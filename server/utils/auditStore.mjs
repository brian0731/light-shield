/**
 * Persistent Local State + SHA-256 Hash-Chained Audit Log (Light Protocol compatible)
 * Stores everything cleanly inside `<root>/data/` with zero database server required.
 */

import crypto from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'

const PROTECTED_LOOPBACK_IPS = new Set(['127.0.0.1', '::1', '0.0.0.0', '::'])

export function isValidNginxIp(ip) {
  const cleaned = String(ip || '').trim()
  if (!cleaned || /\s|[;{}#]/.test(cleaned)) return false
  return net.isIP(cleaned) !== 0
}

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true })
}

function canonicalJson(obj) {
  const sorted = Object.keys(obj)
    .sort()
    .reduce((acc, k) => {
      acc[k] = obj[k]
      return acc
    }, {})
  return JSON.stringify(sorted)
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex')
}

export class ShieldStore {
  constructor(dataDir = path.resolve(process.cwd(), 'data')) {
    this.dataDir = dataDir
    this.stateFile = path.join(this.dataDir, 'state.json')
    this.auditFile = path.join(this.dataDir, 'audit.jsonl')
    this.nginxBlocklistFile = path.join(this.dataDir, 'nginx-blocklist.conf')
    this.reportsDir = path.join(this.dataDir, 'reports')
    this._lastGoodState = null
    ensureDir(this.dataDir)
    ensureDir(this.reportsDir)
  }

  _emptyState() {
    return {
      events: [],
      tempBlocks: {},
      blockHistory: [],
      approvals: []
    }
  }

  _cloneState(state) {
    return JSON.parse(JSON.stringify(state))
  }

  _normalizeState(parsed) {
    return {
      events: Array.isArray(parsed?.events) ? parsed.events : [],
      tempBlocks:
        parsed?.tempBlocks && typeof parsed.tempBlocks === 'object' && !Array.isArray(parsed.tempBlocks)
          ? parsed.tempBlocks
          : {},
      blockHistory: Array.isArray(parsed?.blockHistory) ? parsed.blockHistory : [],
      approvals: Array.isArray(parsed?.approvals) ? parsed.approvals : []
    }
  }

  loadState() {
    if (!fs.existsSync(this.stateFile)) {
      return this._lastGoodState ? this._cloneState(this._lastGoodState) : this._emptyState()
    }
    try {
      const raw = fs.readFileSync(this.stateFile, 'utf8')
      const parsed = JSON.parse(raw)
      const normalized = this._normalizeState(parsed)
      this._lastGoodState = this._cloneState(normalized)
      return normalized
    } catch {
      // Never silently wipe active tempBlocks when a concurrent read/sync hits a partial file.
      if (this._lastGoodState) {
        return this._cloneState(this._lastGoodState)
      }
      try {
        const backupPath = path.join(this.dataDir, `state.corrupt-${Date.now()}.json`)
        fs.copyFileSync(this.stateFile, backupPath)
      } catch {
        // Ignore backup failure if file disappeared mid-read
      }
      return this._emptyState()
    }
  }

  saveState(state) {
    ensureDir(this.dataDir)
    // Keep bounded history to limit disk usage cleanly
    const normalized = this._normalizeState(state)
    const trimmed = {
      events: normalized.events.slice(-500),
      tempBlocks: normalized.tempBlocks,
      blockHistory: normalized.blockHistory.slice(-100),
      approvals: normalized.approvals.slice(-200)
    }
    const serialized = JSON.stringify(trimmed, null, 2)
    const tmpFile = `${this.stateFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`
    try {
      fs.writeFileSync(tmpFile, serialized, 'utf8')
      try {
        fs.renameSync(tmpFile, this.stateFile)
      } catch {
        // Fallback for Windows/OneDrive transient rename locks
        fs.writeFileSync(this.stateFile, serialized, 'utf8')
      }
    } finally {
      if (fs.existsSync(tmpFile)) {
        try {
          fs.unlinkSync(tmpFile)
        } catch {
          // ignore cleanup failure
        }
      }
    }
    this._lastGoodState = this._cloneState(trimmed)
  }

  pruneExpiredBlocks(nowMs = Date.now()) {
    const state = this.loadState()
    let changed = false
    for (const [ip, info] of Object.entries(state.tempBlocks)) {
      if (!info.permanent && info.expiresAtMs && info.expiresAtMs <= nowMs) {
        state.blockHistory.push({
          ...info,
          ip: info.ip || ip,
          endedAt: new Date(nowMs).toISOString(),
          endReason: 'EXPIRED',
          endedBy: 'system-expiry'
        })
        delete state.tempBlocks[ip]
        changed = true
      }
    }
    if (changed) this.saveState(state)
    return state
  }

  isBlocked(ip, nowMs = Date.now()) {
    const state = this.pruneExpiredBlocks(nowMs)
    return state.tempBlocks[ip] || null
  }

  addTempBlock(ip, reasonZh, minutes = 30, actor = 'shield-auto', extra = {}) {
    const state = this.pruneExpiredBlocks()
    const isPermanent =
      Boolean(extra.permanent) ||
      minutes === 'permanent' ||
      minutes === Infinity ||
      Number(minutes) === -1
    const parsedMinutes = Number(minutes)
    const safeMinutes = isPermanent
      ? null
      : Number.isFinite(parsedMinutes) && parsedMinutes > 0
        ? Math.min(Math.round(parsedMinutes), 43200)
        : 30
    const isTest =
      extra.isTest !== undefined
        ? Boolean(extra.isTest)
        : /^\[TEST\]/i.test(String(reasonZh || '').trim()) || /test/i.test(String(actor || ''))
    const nowMs = Date.now()
    const expiresAtMs = isPermanent ? null : nowMs + safeMinutes * 60_000
    state.tempBlocks[ip] = {
      ip,
      reasonZh,
      actor,
      isTest,
      permanent: isPermanent,
      durationMinutes: safeMinutes,
      blockedAt: new Date(nowMs).toISOString(),
      expiresAt: isPermanent ? null : new Date(expiresAtMs).toISOString(),
      expiresAtMs
    }
    this.saveState(state)
    return state.tempBlocks[ip]
  }

  removeTempBlock(ip, endedBy = 'node0-human') {
    const state = this.loadState()
    const existing = state.tempBlocks[ip]
    const existed = Boolean(existing)
    if (existed) {
      state.blockHistory.push({
        ...existing,
        ip: existing.ip || ip,
        endedAt: new Date().toISOString(),
        endReason: 'MANUAL_UNBLOCK',
        endedBy
      })
      delete state.tempBlocks[ip]
      this.saveState(state)
    }
    return existed
  }

  /**
   * Atomically render data/nginx-blocklist.conf for full-server Nginx `include`.
   * Strictly excludes ADMIN_ALLOWLIST_IPS, loopback IPs, invalid IP strings, and [TEST] blocks.
   */
  syncNginxBlocklist({ allowlist = [], includeTest = false, nowMs = Date.now() } = {}) {
    ensureDir(this.dataDir)
    const state = this.pruneExpiredBlocks(nowMs)
    const allowSet = new Set(
      [...PROTECTED_LOOPBACK_IPS, ...(Array.isArray(allowlist) ? allowlist : [])].map((x) =>
        String(x).trim()
      )
    )

    const prodIps = []
    let skippedTestCount = 0
    let skippedAllowlistCount = 0
    let skippedInvalidCount = 0

    for (const blk of Object.values(state.tempBlocks)) {
      const ip = String(blk.ip || '').trim()
      const blockIsTest =
        Boolean(blk.isTest) ||
        /^\[TEST\]/i.test(String(blk.reasonZh || '').trim()) ||
        /test/i.test(String(blk.actor || ''))

      if (!includeTest && blockIsTest) {
        skippedTestCount++
        continue
      }
      if (allowSet.has(ip)) {
        skippedAllowlistCount++
        continue
      }
      if (!isValidNginxIp(ip)) {
        skippedInvalidCount++
        continue
      }
      prodIps.push(ip)
    }

    prodIps.sort()

    const lines = [
      '# Light Shield auto-generated Nginx full-server blocklist (DO NOT EDIT MANUALLY)',
      '# Include this file inside Nginx http { ... } block for server-wide protection.',
      `# Active PROD blocked IPs: ${prodIps.length} (skipped: ${skippedTestCount} TEST, ${skippedAllowlistCount} allowlist, ${skippedInvalidCount} invalid)`,
      ...prodIps.map((ip) => `deny ${ip};`),
      ''
    ]
    const content = lines.join('\n')

    // Only write if content actually changed (keeps mtime/hash stable for reload scripts)
    const existing = fs.existsSync(this.nginxBlocklistFile)
      ? fs.readFileSync(this.nginxBlocklistFile, 'utf8')
      : null

    let changed = existing !== content
    if (changed) {
      const tmpFile = `${this.nginxBlocklistFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`
      try {
        fs.writeFileSync(tmpFile, content, 'utf8')
        try {
          fs.renameSync(tmpFile, this.nginxBlocklistFile)
        } catch {
          fs.writeFileSync(this.nginxBlocklistFile, content, 'utf8')
        }
      } finally {
        if (fs.existsSync(tmpFile)) {
          try {
            fs.unlinkSync(tmpFile)
          } catch {
            // ignore cleanup error
          }
        }
      }
    }

    return {
      filePath: this.nginxBlocklistFile,
      changed,
      activeProdCount: prodIps.length,
      skippedTestCount,
      skippedAllowlistCount,
      skippedInvalidCount,
      ips: prodIps
    }
  }

  recordEvent(eventRecord) {
    const state = this.pruneExpiredBlocks()
    state.events.push(eventRecord)
    this.saveState(state)
    return eventRecord
  }

  enqueueApproval(approvalRecord) {
    const state = this.loadState()
    state.approvals.push(approvalRecord)
    this.saveState(state)
    return approvalRecord
  }

  resolveApproval(id, resolution, note = '') {
    const state = this.loadState()
    const item = state.approvals.find((a) => a.id === id)
    if (!item) return null
    item.status = resolution // APPROVED | DISMISSED
    item.resolvedAt = new Date().toISOString()
    item.node0Note = note
    this.saveState(state)
    return item
  }

  _lastAuditHash() {
    if (!fs.existsSync(this.auditFile)) return 'GENESIS'
    const lines = fs
      .readFileSync(this.auditFile, 'utf8')
      .split(/\r?\n/)
      .filter((l) => l.trim())
    if (lines.length === 0) return 'GENESIS'
    return JSON.parse(lines[lines.length - 1]).entry_hash || 'GENESIS'
  }

  appendAudit({ decision, risk, ruleId, tool, action, outcome, node0Approved = null, note = '' }) {
    ensureDir(this.dataDir)
    const prev_hash = this._lastAuditHash()
    const payload = {
      timestamp: new Date().toISOString(),
      prev_hash,
      decision,
      risk,
      rule_id: ruleId,
      tool,
      action,
      outcome,
      node0_approved: node0Approved,
      note
    }
    const entry_hash = sha256(canonicalJson(payload))
    const entry = { ...payload, entry_hash }
    fs.appendFileSync(this.auditFile, `${JSON.stringify(entry)}\n`, 'utf8')
    return entry
  }

  readAuditLog(limit = 50) {
    if (!fs.existsSync(this.auditFile)) return []
    const lines = fs
      .readFileSync(this.auditFile, 'utf8')
      .split(/\r?\n/)
      .filter((l) => l.trim())
    return lines.slice(-limit).map((l) => JSON.parse(l))
  }

  verifyAuditLog() {
    if (!fs.existsSync(this.auditFile)) {
      return { valid: true, entries: 0, message: '尚無審計紀錄（空日誌）' }
    }
    const lines = fs
      .readFileSync(this.auditFile, 'utf8')
      .split(/\r?\n/)
      .filter((l) => l.trim())
    let expectedPrev = 'GENESIS'
    let count = 0

    for (let i = 0; i < lines.length; i++) {
      const entry = JSON.parse(lines[i])
      if (entry.prev_hash !== expectedPrev) {
        return {
          valid: false,
          entries: count,
          failedLine: i + 1,
          message: `第 ${i + 1} 筆紀錄雜湊鏈斷裂（prev_hash 不符）`
        }
      }
      const { entry_hash, ...payload } = entry
      const recomputed = sha256(canonicalJson(payload))
      if (entry_hash !== recomputed) {
        return {
          valid: false,
          entries: count,
          failedLine: i + 1,
          message: `第 ${i + 1} 筆紀錄內容疑遭竄改（entry_hash 不符）`
        }
      }
      expectedPrev = entry_hash
      count++
    }

    return {
      valid: true,
      entries: count,
      lastHash: expectedPrev,
      message: `SHA-256 雜湊鏈完整，共驗證 ${count} 筆紀錄。`
    }
  }

  saveDailyReports(dateStr, { defenseMarkdown, lightProtocolMarkdown, summaryJson }) {
    ensureDir(this.reportsDir)
    const defensePath = path.join(this.reportsDir, `defense-${dateStr}.md`)
    const protocolPath = path.join(this.reportsDir, `light-protocol-${dateStr}.md`)
    const jsonPath = path.join(this.reportsDir, `summary-${dateStr}.json`)

    fs.writeFileSync(defensePath, defenseMarkdown, 'utf8')
    fs.writeFileSync(protocolPath, lightProtocolMarkdown, 'utf8')
    fs.writeFileSync(jsonPath, JSON.stringify(summaryJson, null, 2), 'utf8')

    return { defensePath, protocolPath, jsonPath }
  }

  listReportDates() {
    if (!fs.existsSync(this.reportsDir)) return []
    return fs
      .readdirSync(this.reportsDir)
      .filter((f) => f.startsWith('summary-') && f.endsWith('.json'))
      .map((f) => f.replace('summary-', '').replace('.json', ''))
      .sort()
      .reverse()
  }

  readDailyReports(dateStr) {
    const defensePath = path.join(this.reportsDir, `defense-${dateStr}.md`)
    const protocolPath = path.join(this.reportsDir, `light-protocol-${dateStr}.md`)
    const jsonPath = path.join(this.reportsDir, `summary-${dateStr}.json`)
    if (!fs.existsSync(jsonPath)) return null
    return {
      date: dateStr,
      defenseMarkdown: fs.existsSync(defensePath) ? fs.readFileSync(defensePath, 'utf8') : '',
      lightProtocolMarkdown: fs.existsSync(protocolPath) ? fs.readFileSync(protocolPath, 'utf8') : '',
      summary: JSON.parse(fs.readFileSync(jsonPath, 'utf8'))
    }
  }
}
