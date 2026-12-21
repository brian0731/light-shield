/**
 * Persistent Local State + SHA-256 Hash-Chained Audit Log (Light Protocol compatible)
 * Stores everything cleanly inside `<root>/data/` with zero database server required.
 */

import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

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
    this.reportsDir = path.join(this.dataDir, 'reports')
    ensureDir(this.dataDir)
    ensureDir(this.reportsDir)
  }

  loadState() {
    if (!fs.existsSync(this.stateFile)) {
      return {
        events: [],
        tempBlocks: {},
        approvals: []
      }
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(this.stateFile, 'utf8'))
      return {
        events: Array.isArray(parsed.events) ? parsed.events : [],
        tempBlocks: parsed.tempBlocks && typeof parsed.tempBlocks === 'object' ? parsed.tempBlocks : {},
        approvals: Array.isArray(parsed.approvals) ? parsed.approvals : []
      }
    } catch {
      return { events: [], tempBlocks: {}, approvals: [] }
    }
  }

  saveState(state) {
    ensureDir(this.dataDir)
    // Keep latest 500 events and 200 approvals to bound disk usage cleanly
    const trimmed = {
      events: state.events.slice(-500),
      tempBlocks: state.tempBlocks,
      approvals: state.approvals.slice(-200)
    }
    fs.writeFileSync(this.stateFile, JSON.stringify(trimmed, null, 2), 'utf8')
  }

  pruneExpiredBlocks(nowMs = Date.now()) {
    const state = this.loadState()
    let changed = false
    for (const [ip, info] of Object.entries(state.tempBlocks)) {
      if (info.expiresAtMs && info.expiresAtMs <= nowMs) {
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

  addTempBlock(ip, reasonZh, minutes = 30, actor = 'shield-auto') {
    const state = this.pruneExpiredBlocks()
    const nowMs = Date.now()
    const expiresAtMs = nowMs + minutes * 60_000
    state.tempBlocks[ip] = {
      ip,
      reasonZh,
      actor,
      blockedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresAtMs
    }
    this.saveState(state)
    return state.tempBlocks[ip]
  }

  removeTempBlock(ip) {
    const state = this.loadState()
    const existed = Boolean(state.tempBlocks[ip])
    delete state.tempBlocks[ip]
    this.saveState(state)
    return existed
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
