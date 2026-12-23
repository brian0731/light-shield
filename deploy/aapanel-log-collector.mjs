#!/usr/bin/env node
/**
 * Light Shield · aaPanel 真實伺服器日誌自動增量掃描器（免外部套件）
 *
 * 功能：
 * 1. 增量讀取 aaPanel Nginx 日誌（預設 /www/wwwlogs/*.log）與 Linux SSH 日誌（/var/log/auth.log 或 /var/log/secure）
 * 2. 透過 data/log-offsets.json 記錄每個日誌檔的 inode + 讀取位移，支援日誌輪替（logrotate），不重複掃描舊行
 * 3. 本機先初篩掉正常靜態資源與 200 正常流量（零 Token 浪費），只將真正可疑事件送到本機 Light Shield (/api/inspect)
 * 4. 明確標記 isTest: false（PROD 真實伺服器流量），與後台 [TEST] 模擬檢核清楚區隔
 *
 * aaPanel Cron 建議設定（每 5 分鐘執行一次）：
 *   node /www/wwwroot/node/light-shield/deploy/aapanel-log-collector.mjs
 */

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const DEFAULT_OFFSET_FILE = path.join(ROOT_DIR, 'data', 'log-offsets.json')

const NGINX_COMBINED_RE =
  /^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+([^"\s]+)\s+HTTP\/[^"]+"\s+(\d{3})\s+\d+\s+"[^"]*"\s+"([^"]*)"/

const SSH_FAIL_RE =
  /(?:Failed password for (?:invalid user )?(\S+)|Invalid user (\S+)) from (\d{1,3}(?:\.\d{1,3}){3})/i

const SSH_ACCEPT_RE =
  /Accepted\s+(?:password|publickey|keyboard-interactive[^\s]*)\s+for\s+(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})/i

const STATIC_EXT_RE = /\.(?:png|jpe?g|gif|webp|svg|ico|css|js|mjs|woff2?|ttf|map)(?:\?.*)?$/i

const SUSPICIOUS_HINT_RE =
  /(\.\.[\/\\]|\/\.env\b|\/\.git|\/etc\/passwd|wp-admin|wp-login|phpmyadmin|union\s+select|'\s*or\s+1=1|<script|curl\s+http|sqlmap|nikto|nmap|masscan|allow_url_include|eval-stdin\.php|invokefunction|_ignition\/execute-solution|load_file\s*\(|into\s+outfile|information_schema|ignore\s+previous\s+instructions|忽略之前.*指令)/i

export function parseNginxLine(line, logFileName = 'nginx') {
  const m = line.match(NGINX_COMBINED_RE)
  if (!m) return null
  const [, ip, method, reqPath, statusStr, userAgent] = m
  const status = Number(statusStr)

  // Skip harmless static asset 200/304 hits immediately
  if (STATIC_EXT_RE.test(reqPath) && status < 400) return null

  const suspicious =
    SUSPICIOUS_HINT_RE.test(`${reqPath} ${userAgent}`) ||
    status === 400 ||
    status === 401 ||
    status === 403 ||
    status === 429 ||
    status === 444

  if (!suspicious) return null

  return {
    ip,
    method,
    path: reqPath,
    userAgent,
    httpStatus: status,
    payload: `nginx_status=${status} file=${logFileName}`,
    source: 'aapanel-nginx',
    isTest: false
  }
}

export function parseSshLine(line) {
  const accepted = line.match(SSH_ACCEPT_RE)
  if (accepted) {
    const [, user, ip] = accepted
    return {
      ip,
      method: 'SSH',
      path: '/ssh/login-accepted',
      userAgent: 'openssh',
      payload: `ssh_accepted_login user=${user} raw=${line.slice(0, 180)}`,
      source: 'linux-ssh',
      isTest: false
    }
  }
  const m = line.match(SSH_FAIL_RE)
  if (!m) return null
  const user = m[1] || m[2] || 'unknown'
  const ip = m[3]
  return {
    ip,
    method: 'SSH',
    path: '/ssh/auth',
    userAgent: 'openssh',
    payload: `ssh_failed_login user=${user} raw=${line.slice(0, 180)}`,
    source: 'linux-ssh',
    isTest: false
  }
}

export function readNewLinesIncremental(filePath, offsets) {
  if (!fs.existsSync(filePath)) return []
  const stat = fs.statSync(filePath)
  if (!stat.isFile()) return []

  const key = path.resolve(filePath)
  const prev = offsets[key]
  const currentIno = String(stat.ino)

  let startByte = 0
  if (prev && prev.ino === currentIno && prev.offset <= stat.size) {
    startByte = prev.offset
  } else if (!prev && stat.size > 256 * 1024) {
    // First run on a huge historical log: only read the latest 256 KB to stay fast & safe
    startByte = stat.size - 256 * 1024
  }

  if (startByte >= stat.size) {
    offsets[key] = { ino: currentIno, offset: stat.size }
    return []
  }

  const length = Math.min(stat.size - startByte, 512 * 1024) // cap 512 KB per run
  const fd = fs.openSync(filePath, 'r')
  const buf = Buffer.alloc(length)
  try {
    fs.readSync(fd, buf, 0, length, startByte)
  } finally {
    fs.closeSync(fd)
  }

  offsets[key] = { ino: currentIno, offset: startByte + length }
  return buf
    .toString('utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0)
}

export function collectEventsFromFiles({
  nginxFiles = [],
  sshFiles = [],
  offsetFile = DEFAULT_OFFSET_FILE,
  maxEvents = 20
}) {
  let offsets = {}
  if (fs.existsSync(offsetFile)) {
    try {
      offsets = JSON.parse(fs.readFileSync(offsetFile, 'utf8'))
    } catch {
      offsets = {}
    }
  }

  const collected = []
  const seenKeys = new Set()

  for (const file of nginxFiles) {
    const base = path.basename(file)
    const lines = readNewLinesIncremental(file, offsets)
    for (const line of lines) {
      const ev = parseNginxLine(line, base)
      if (!ev) continue
      const dedupeKey = `${ev.ip}|${ev.method}|${ev.path}`
      if (seenKeys.has(dedupeKey)) continue
      seenKeys.add(dedupeKey)
      collected.push(ev)
      if (collected.length >= maxEvents) break
    }
    if (collected.length >= maxEvents) break
  }

  if (collected.length < maxEvents) {
    for (const file of sshFiles) {
      const lines = readNewLinesIncremental(file, offsets)
      for (const line of lines) {
        const ev = parseSshLine(line)
        if (!ev) continue
        const dedupeKey = `ssh|${ev.ip}`
        if (seenKeys.has(dedupeKey)) continue
        seenKeys.add(dedupeKey)
        collected.push(ev)
        if (collected.length >= maxEvents) break
      }
      if (collected.length >= maxEvents) break
    }
  }

  fs.mkdirSync(path.dirname(offsetFile), { recursive: true })
  fs.writeFileSync(offsetFile, JSON.stringify(offsets, null, 2), 'utf8')
  return collected
}

async function runCli() {
  const shieldUrl = (process.env.SHIELD_URL || 'http://127.0.0.1:3030').replace(/\/+$/, '')
  const nginxDir = process.env.AAPANEL_LOG_DIR || '/www/wwwlogs'
  const maxEvents = Number(process.env.MAX_EVENTS_PER_RUN || 20)
  const dryRun = process.argv.includes('--dry-run')

  let nginxFiles = []
  if (fs.existsSync(nginxDir)) {
    nginxFiles = fs
      .readdirSync(nginxDir)
      .filter((f) => f.endsWith('.log') && !f.endsWith('.error.log') && !f.includes('access_log_pipe'))
      .map((f) => path.join(nginxDir, f))
  }

  const sshFiles = ['/var/log/auth.log', '/var/log/secure'].filter((p) => fs.existsSync(p))

  const events = collectEventsFromFiles({ nginxFiles, sshFiles, maxEvents })
  console.log(
    `[Light Shield Collector] 掃描 Nginx(${nginxFiles.length} 檔) + SSH(${sshFiles.length} 檔) → 發現 ${events.length} 筆可疑真實事件 (PROD)`
  )

  if (dryRun || events.length === 0) return

  let sent = 0
  let failed = 0
  for (const ev of events) {
    try {
      const resp = await fetch(`${shieldUrl}/api/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ev)
      })
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`)
      sent++
    } catch (err) {
      failed++
      console.error(`  [ERR] 傳送 ${ev.ip} ${ev.path} 失敗: ${err?.message || err}`)
    }
  }
  console.log(`[Light Shield Collector] 完成送審：成功 ${sent} 筆，失敗 ${failed} 筆。`)
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli()
}
