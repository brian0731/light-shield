import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'

/**
 * Light Shield · Phase 4 Host Software Fingerprint × CVE Version Risk Matcher
 *
 * Pure deterministic SemVer/version-range comparator that matches a server's
 * actual Node.js, PHP (single or multi-version aaPanel), MySQL/MariaDB, and Nginx
 * versions against VulnerabilityIntel records (both curated and NIST NVD 2.0).
 *
 * Honest boundary:
 * - Only marks `AFFECTED` or `SAFE` when a concrete version range/constraint can be parsed.
 * - When a CVE record lacks machine-parseable version bounds (e.g., generic prose or
 *   framework-level package version), honestly marks `CHECK_REQUIRED` rather than guessing.
 */

export function extractSemver(raw) {
  const s = String(raw || '').trim()
  if (!s) return ''
  // Match major.minor(.patch) ignoring leading 'v' or vendor text like 'nginx/1.24.0' or 'mysql Ver 8.0.36'
  const m = s.match(/(?:^|[^0-9])v?(\d{1,3}\.\d{1,3}(?:\.\d{1,4})?)(?:[^0-9]|$)/i)
  return m ? m[1] : ''
}

export function parseVersionTuple(verStr) {
  const clean = extractSemver(verStr)
  if (!clean) return null
  const parts = clean.split('.').map((n) => Number(n))
  if (parts.some((n) => !Number.isFinite(n))) return null
  return [parts[0] || 0, parts[1] || 0, parts[2] || 0]
}

export function compareVersions(aStr, bStr) {
  const a = Array.isArray(aStr) ? aStr : parseVersionTuple(aStr)
  const b = Array.isArray(bStr) ? bStr : parseVersionTuple(bStr)
  if (!a || !b) return 0
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i] ? 1 : -1
  }
  return 0
}

export function normalizeHostStackInput(input = {}) {
  const nodeVersion = extractSemver(input.nodeVersion || input.node || '')
  const mysqlVersion = extractSemver(input.mysqlVersion || input.mysql || '')
  const nginxVersion = extractSemver(input.nginxVersion || input.nginx || '')

  const phpListRaw = []
  if (Array.isArray(input.phpVersions)) {
    for (const v of input.phpVersions) {
      const parsed = extractSemver(v)
      if (parsed) phpListRaw.push(parsed)
    }
  } else if (typeof input.phpVersions === 'string' && input.phpVersions.trim()) {
    for (const part of input.phpVersions.split(/[,;\s]+/)) {
      const parsed = extractSemver(part)
      if (parsed) phpListRaw.push(parsed)
    }
  }
  const primaryPhp = extractSemver(input.phpVersion || input.php || '')
  if (primaryPhp && !phpListRaw.includes(primaryPhp)) {
    phpListRaw.unshift(primaryPhp)
  }
  const phpVersions = Array.from(new Set(phpListRaw)).sort((a, b) => compareVersions(b, a))
  const phpVersion = primaryPhp || phpVersions[0] || ''

  return {
    hostKey: String(input.hostKey || 'primary-host').slice(0, 64),
    hostname: String(input.hostname || os.hostname() || 'server').slice(0, 128),
    osRelease: String(input.osRelease || `${os.platform()} ${os.release()}`).slice(0, 160),
    nodeVersion,
    phpVersion,
    phpVersions,
    mysqlVersion,
    nginxVersion,
    source: String(input.source || 'manual').slice(0, 64),
    collectedAt: input.collectedAt ? new Date(input.collectedAt).toISOString() : new Date().toISOString()
  }
}

function safeRunVersionCmd(bin, args = ['-v']) {
  try {
    const out = execFileSync(bin, args, {
      encoding: 'utf8',
      timeout: 2500,
      stdio: ['ignore', 'pipe', 'pipe']
    })
    return String(out || '').trim()
  } catch (err) {
    // nginx -v prints to stderr and exits 0; some binaries write stderr even on non-zero
    const stderr = err?.stderr ? String(err.stderr).trim() : ''
    const stdout = err?.stdout ? String(err.stdout).trim() : ''
    return (stdout || stderr).trim()
  }
}

/**
 * Safely read actual local server versions (read-only binary `--version` checks).
 * Supports aaPanel multi-PHP installations under `/www/server/php/<ver>/bin/php`
 * and aaPanel Nginx under `/www/server/nginx/sbin/nginx`.
 */
export function detectLocalHostStack() {
  const nodeRaw = process.version || safeRunVersionCmd('node', ['-v'])
  const nodeVersion = extractSemver(nodeRaw)

  // Collect all PHP versions (aaPanel multi-PHP + system PATH php)
  const phpFound = []
  const sysPhp = extractSemver(safeRunVersionCmd('php', ['-v']))
  if (sysPhp) phpFound.push(sysPhp)

  try {
    if (fs.existsSync('/www/server/php')) {
      const dirs = fs.readdirSync('/www/server/php')
      for (const dir of dirs) {
        const phpBin = `/www/server/php/${dir}/bin/php`
        if (fs.existsSync(phpBin)) {
          const v = extractSemver(safeRunVersionCmd(phpBin, ['-v']))
          if (v) phpFound.push(v)
        }
      }
    }
  } catch {
    // non-aaPanel / Windows host
  }

  // MySQL / MariaDB
  let mysqlRaw = safeRunVersionCmd('mysql', ['--version'])
  if (!extractSemver(mysqlRaw) && fs.existsSync('/www/server/mysql/bin/mysql')) {
    mysqlRaw = safeRunVersionCmd('/www/server/mysql/bin/mysql', ['--version'])
  }
  const mysqlVersion = extractSemver(mysqlRaw)

  // Nginx (prefer aaPanel binary if present)
  let nginxRaw = ''
  if (fs.existsSync('/www/server/nginx/sbin/nginx')) {
    nginxRaw = safeRunVersionCmd('/www/server/nginx/sbin/nginx', ['-v'])
  }
  if (!extractSemver(nginxRaw)) {
    nginxRaw = safeRunVersionCmd('nginx', ['-v'])
  }
  const nginxVersion = extractSemver(nginxRaw)

  let osRelease = `${os.type()} ${os.release()}`
  try {
    if (fs.existsSync('/etc/os-release')) {
      const content = fs.readFileSync('/etc/os-release', 'utf8')
      const pretty = content.match(/PRETTY_NAME="([^"]+)"/)
      if (pretty?.[1]) osRelease = pretty[1]
    }
  } catch {
    // ignore
  }

  return normalizeHostStackInput({
    hostname: os.hostname(),
    osRelease,
    nodeVersion,
    phpVersion: phpFound[0] || '',
    phpVersions: phpFound,
    mysqlVersion,
    nginxVersion,
    source: 'local-auto-detect',
    collectedAt: new Date().toISOString()
  })
}

/**
 * Extract concrete version constraints from `affectedVersions` and NVD `descriptionZh`.
 * Each constraint: { min, minInclusive, max, maxInclusive, branchMajor, branchMinor, label }
 */
export function extractVersionConstraints(text) {
  const src = String(text || '')
  if (!src.trim()) return []
  const constraints = []
  const seen = new Set()

  const add = (c) => {
    const key = `${c.branchMajor ?? '*'}.${c.branchMinor ?? '*'}|${c.min || ''}|${c.minInclusive ? 1 : 0}|${c.max || ''}|${c.maxInclusive ? 1 : 0}`
    if (seen.has(key)) return
    seen.add(key)
    constraints.push(c)
  }

  // Pattern 1: "from 8.2.* before 8.2.28" / "from 8.2.0 before 8.2.28" / "from 1.25.0 through 1.27.3"
  const fromRe = /from\s+(\d+\.\d+)(?:\.(\d+|\*|x))?\s+(before|prior\s+to|through|to|up\s+to)\s+(\d+\.\d+(?:\.\d+)?)/gi
  let m
  while ((m = fromRe.exec(src)) !== null) {
    const startBase = m[1]
    const startPatch = m[2]
    const op = m[3].toLowerCase()
    const endVer = m[4]
    const minVer = !startPatch || startPatch === '*' || startPatch.toLowerCase() === 'x' ? `${startBase}.0` : `${startBase}.${startPatch}`
    const maxInclusive = op === 'through' || op === 'to' || op.startsWith('up')
    add({
      min: minVer,
      minInclusive: true,
      max: endVer,
      maxInclusive,
      label: `${minVer} ${maxInclusive ? '<=' : '<'} v ${maxInclusive ? '<=' : '<'} ${endVer}`
    })
  }

  // Pattern 2: "8.3 < 8.3.8", "20.x < 20.18.2", "22.x <= 22.13.1"
  const branchOpRe = /(\d+)\.(\d+|x|\*)(?:\.x|\.\*)?\s*(<=|<)\s*(\d+\.\d+(?:\.\d+)?)/gi
  while ((m = branchOpRe.exec(src)) !== null) {
    const maj = Number(m[1])
    const minPart = m[2]
    const op = m[3]
    const bound = m[4]
    add({
      branchMajor: maj,
      branchMinor: minPart === 'x' || minPart === '*' ? null : Number(minPart),
      min: minPart === 'x' || minPart === '*' ? `${maj}.0.0` : `${maj}.${minPart}.0`,
      minInclusive: true,
      max: bound,
      maxInclusive: op === '<=',
      label: `${maj}.${minPart} ${op} ${bound}`
    })
  }

  // Pattern 3: Explicit range "5.4 – 8.5", "8.0.0-8.0.40", "11.1.4 - 15.2.2"
  const rangeRe = /(\d+\.\d+(?:\.\d+)?)\s*(?:–|—|-|~|to)\s*(\d+\.\d+(?:\.\d+)?)/gi
  while ((m = rangeRe.exec(src)) !== null) {
    const lo = m[1]
    const hi = m[2]
    // Guard against dates like 2026-10 or CVE IDs like 2024-4577
    const loTuple = parseVersionTuple(lo)
    const hiTuple = parseVersionTuple(hi)
    if (!loTuple || !hiTuple) continue
    if (loTuple[0] > 100 || hiTuple[0] > 100) continue
    if (compareVersions(loTuple, hiTuple) > 0) continue
    // If upper bound has only 2 parts like "8.5", include all 8.5.x patches (8.5.9999)
    const hiExpanded = hi.split('.').length === 2 ? `${hi}.9999` : hi
    add({
      min: lo.split('.').length === 2 ? `${lo}.0` : lo,
      minInclusive: true,
      max: hiExpanded,
      maxInclusive: true,
      label: `${lo} – ${hi}`
    })
  }

  // Pattern 4: Explicit NVD CPE range format injected by our syncer: ">= 8.2.0, < 8.2.28"
  // MUST run before standalone `< Y` so lower bounds (e.g. >= 1.25.0) are never lost!
  const cpePairRe = /(>=|>)\s*(\d+\.\d+(?:\.\d+)?)\s*,\s*(<=|<)\s*(\d+\.\d+(?:\.\d+)?)/g
  while ((m = cpePairRe.exec(src)) !== null) {
    add({
      min: m[2],
      minInclusive: m[1] === '>=',
      max: m[4],
      maxInclusive: m[3] === '<=',
      label: `${m[1]} ${m[2]}, ${m[3]} ${m[4]}`
    })
  }

  // Pattern 5: Standalone "< 8.3.8", "<= 8.0.40", "before 22.14.0", "prior to 1.27.4", "8.0.40 and prior/earlier"
  const upperBeforeRe = /(?:^|[\s,(;])(?:<=|<|before|prior\s+to|earlier\s+than)\s*v?(\d+\.\d+(?:\.\d+)?)/gi
  while ((m = upperBeforeRe.exec(src)) !== null) {
    const full = m[0]
    const bound = m[1]
    const t = parseVersionTuple(bound)
    if (!t || t[0] > 100) continue
    // Skip if already captured with a branch or lower bound in Patterns 1-4
    const alreadyCovered = constraints.some((c) => c.max === bound)
    if (alreadyCovered) continue
    const inclusive = full.includes('<=')
    add({
      min: null,
      minInclusive: true,
      max: bound,
      maxInclusive: inclusive,
      label: `${inclusive ? '<=' : '<'} ${bound}`
    })
  }

  const andPriorRe = /(\d+\.\d+(?:\.\d+)?)\s+and\s+(?:prior|earlier)/gi
  while ((m = andPriorRe.exec(src)) !== null) {
    const bound = m[1]
    const t = parseVersionTuple(bound)
    if (!t || t[0] > 100) continue
    add({
      branchMajor: t[0],
      branchMinor: t[1],
      min: `${t[0]}.${t[1]}.0`,
      minInclusive: true,
      max: bound,
      maxInclusive: true,
      label: `${t[0]}.${t[1]}.x <= ${bound}`
    })
  }

  return constraints
}

function versionSatisfiesConstraint(verTuple, c) {
  if (c.branchMajor !== undefined && c.branchMajor !== null && verTuple[0] !== c.branchMajor) {
    return false
  }
  if (c.branchMinor !== undefined && c.branchMinor !== null && verTuple[1] !== c.branchMinor) {
    return false
  }
  if (c.min) {
    const cmpMin = compareVersions(verTuple, c.min)
    if (c.minInclusive ? cmpMin < 0 : cmpMin <= 0) return false
  }
  if (c.max) {
    const cmpMax = compareVersions(verTuple, c.max)
    if (c.maxInclusive ? cmpMax > 0 : cmpMax >= 0) return false
  }
  return true
}

function isThirdPartyFrameworkCve(cve) {
  const hay = `${cve?.title || ''} ${cve?.affectedVersions || ''}`.toLowerCase()
  return /\b(next\.js|laravel|thinkphp|phpunit|wordpress|drupal|joomla|symfony|composer)\b/.test(hay)
}

/**
 * Evaluate a single VulnerabilityIntel record against the server's real HostAssetProfile.
 */
export function evaluateCveAgainstHostStack(cve, hostProfile) {
  if (!hostProfile || (!hostProfile.nodeVersion && !hostProfile.phpVersion && !hostProfile.mysqlVersion && !hostProfile.nginxVersion)) {
    return {
      status: 'NO_PROFILE',
      matchedHostVersion: '',
      matchedConstraint: '',
      reasonZh: '尚未偵測或回報本機軟體版本，請點擊「一鍵偵測本機版本」開啟精準比對。'
    }
  }

  const eco = String(cve?.ecosystem || '').toUpperCase()
  let hostVersions = []
  let ecoLabel = eco

  if (eco === 'NODEJS') {
    ecoLabel = 'Node.js'
    if (hostProfile.nodeVersion) hostVersions = [hostProfile.nodeVersion]
  } else if (eco === 'PHP') {
    ecoLabel = 'PHP'
    hostVersions = Array.isArray(hostProfile.phpVersions) && hostProfile.phpVersions.length
      ? hostProfile.phpVersions
      : hostProfile.phpVersion
        ? [hostProfile.phpVersion]
        : []
  } else if (eco === 'MYSQL') {
    ecoLabel = 'MySQL'
    if (hostProfile.mysqlVersion) hostVersions = [hostProfile.mysqlVersion]
  } else if (eco === 'NGINX') {
    ecoLabel = 'Nginx'
    if (hostProfile.nginxVersion) hostVersions = [hostProfile.nginxVersion]
  } else {
    return {
      status: 'CHECK_REQUIRED',
      matchedHostVersion: '',
      matchedConstraint: '',
      reasonZh: `此漏洞屬於 ${eco || '其他'} 生態系，不在本機 4 大核心指紋自動比對範圍。`
    }
  }

  if (hostVersions.length === 0) {
    return {
      status: 'NOT_INSTALLED',
      matchedHostVersion: '',
      matchedConstraint: '',
      reasonZh: `本機未偵測到 ${ecoLabel} 版本（若未安裝此組件，通常不受直接影響）。`
    }
  }

  // Framework/library CVEs (e.g. Next.js, Laravel, PHPUnit, ThinkPHP) depend on app package version,
  // not the base PHP/Node runtime binary version — be honest and mark CHECK_REQUIRED!
  if (isThirdPartyFrameworkCve(cve)) {
    return {
      status: 'CHECK_REQUIRED',
      matchedHostVersion: `${ecoLabel} ${hostVersions.join(' / ')}`,
      matchedConstraint: String(cve?.affectedVersions || '').slice(0, 80),
      reasonZh: `屬應用層框架／套件漏洞（${cve?.affectedVersions || '見說明'}），取決於各網站實際套件版本，建議核對專案或啟用 Nginx 虛擬補丁防禦。`
    }
  }

  // Parse constraints primarily from affectedVersions, then descriptionZh
  const primaryConstraints = extractVersionConstraints(cve?.affectedVersions || '')
  const descConstraints = primaryConstraints.length === 0 ? extractVersionConstraints(cve?.descriptionZh || '') : []
  const constraints = primaryConstraints.length > 0 ? primaryConstraints : descConstraints

  // Fallback for curated MySQL/Nginx branch-level strings like "MySQL 8.0 / 8.4"
  if (constraints.length === 0) {
    const branchMatches = [...String(cve?.affectedVersions || '').matchAll(/(?:^|[^0-9])(\d+\.\d+)(?!\.\d)/g)]
      .map((x) => x[1])
      .filter((v) => Number(v.split('.')[0]) <= 100)

    if (branchMatches.length > 0) {
      for (const hv of hostVersions) {
        const hvBranch = hv.split('.').slice(0, 2).join('.')
        if (branchMatches.includes(hvBranch)) {
          return {
            status: 'AFFECTED',
            matchedHostVersion: `${ecoLabel} ${hv}`,
            matchedConstraint: `${ecoLabel} ${hvBranch}.x 分支`,
            reasonZh: `本機運行 ${ecoLabel} ${hv}，屬於此漏洞涵蓋的 ${hvBranch}.x 分支；請確認已升級至最新小版本或開啟虛擬補丁。`
          }
        }
      }
      return {
        status: 'SAFE',
        matchedHostVersion: `${ecoLabel} ${hostVersions.join(' / ')}`,
        matchedConstraint: branchMatches.join(', '),
        reasonZh: `本機運行 ${ecoLabel} ${hostVersions.join(' / ')}，不在受影響分支（${branchMatches.join(' / ')}）內。`
      }
    }

    return {
      status: 'CHECK_REQUIRED',
      matchedHostVersion: `${ecoLabel} ${hostVersions.join(' / ')}`,
      matchedConstraint: '',
      reasonZh: `本機運行 ${ecoLabel} ${hostVersions.join(' / ')}，但此筆 NVD 紀錄未列出機器可解析的版本區間，請依官方連結人工核對。`
    }
  }

  // Check every installed version of this ecosystem on the host (supports multi-PHP on aaPanel!)
  for (const hv of hostVersions) {
    const tuple = parseVersionTuple(hv)
    if (!tuple) continue
    for (const c of constraints) {
      if (versionSatisfiesConstraint(tuple, c)) {
        return {
          status: 'AFFECTED',
          matchedHostVersion: `${ecoLabel} ${hv}`,
          matchedConstraint: c.label,
          reasonZh: `⚠️ 本機 ${ecoLabel} ${hv} 落在受影響版本區間（${c.label}），建議優先升級版本，並先啟用虛擬補丁防禦！`
        }
      }
    }
  }

  return {
    status: 'SAFE',
    matchedHostVersion: `${ecoLabel} ${hostVersions.join(' / ')}`,
    matchedConstraint: constraints.map((c) => c.label).slice(0, 3).join('; '),
    reasonZh: `✅ 本機 ${ecoLabel} ${hostVersions.join(' / ')} 已高於或不在受影響區間（${constraints.map((c) => c.label).slice(0, 2).join('; ')}）。`
  }
}

const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }
const STATUS_RANK = { AFFECTED: 4, CHECK_REQUIRED: 2, SAFE: 1, NOT_INSTALLED: 0, NO_PROFILE: 0 }

/**
 * Annotate a full list of CVEs with `hostMatch`, compute impact summary counts,
 * and sort AFFECTED + CRITICAL CVEs strictly to the top.
 */
export function evaluateAllCvesAgainstHostStack(cves = [], hostProfile = null) {
  const byEcosystem = {
    NODEJS: { affected: 0, critical: 0, safe: 0, check: 0 },
    PHP: { affected: 0, critical: 0, safe: 0, check: 0 },
    MYSQL: { affected: 0, critical: 0, safe: 0, check: 0 },
    NGINX: { affected: 0, critical: 0, safe: 0, check: 0 }
  }
  let affectedTotal = 0
  let affectedCritical = 0
  let affectedHigh = 0
  let safeTotal = 0
  let checkRequiredTotal = 0

  const enriched = cves.map((cve) => {
    const hostMatch = evaluateCveAgainstHostStack(cve, hostProfile)
    const eco = String(cve?.ecosystem || '').toUpperCase()
    const sev = String(cve?.severity || 'MEDIUM').toUpperCase()
    if (hostMatch.status === 'AFFECTED') {
      affectedTotal++
      if (sev === 'CRITICAL') affectedCritical++
      else if (sev === 'HIGH') affectedHigh++
      if (byEcosystem[eco]) {
        byEcosystem[eco].affected++
        if (sev === 'CRITICAL') byEcosystem[eco].critical++
      }
    } else if (hostMatch.status === 'SAFE') {
      safeTotal++
      if (byEcosystem[eco]) byEcosystem[eco].safe++
    } else if (hostMatch.status === 'CHECK_REQUIRED') {
      checkRequiredTotal++
      if (byEcosystem[eco]) byEcosystem[eco].check++
    }
    return {
      ...cve,
      hostMatch
    }
  })

  enriched.sort((a, b) => {
    const sa = STATUS_RANK[a.hostMatch?.status] ?? 0
    const sb = STATUS_RANK[b.hostMatch?.status] ?? 0
    if (sb !== sa) return sb - sa
    const sevDiff = (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0)
    if (sevDiff !== 0) return sevDiff
    const hitDiff = Number(b.hitCount || 0) - Number(a.hitCount || 0)
    if (hitDiff !== 0) return hitDiff
    return String(b.publishedAt || '').localeCompare(String(a.publishedAt || ''))
  })

  return {
    items: enriched,
    summary: {
      hasProfile: Boolean(
        hostProfile &&
          (hostProfile.nodeVersion ||
            hostProfile.phpVersion ||
            hostProfile.mysqlVersion ||
            hostProfile.nginxVersion)
      ),
      affectedTotal,
      affectedCritical,
      affectedHigh,
      safeTotal,
      checkRequiredTotal,
      byEcosystem
    }
  }
}
