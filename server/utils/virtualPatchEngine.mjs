/**
 * Phase 1 · Safe Deterministic Nginx Virtual Patching Engine (Light Protocol Node 0)
 *
 * Security invariants:
 * - AI or users NEVER write arbitrary raw Nginx directives.
 * - Only structured matchTarget (URI | ARGS | HEADER | USER_AGENT) + sanitized regex/header
 *   are compiled deterministically into `if (...) { return 403; }` directives.
 * - Rejects quotes, semicolons, braces, newlines, and ReDoS nested quantifiers.
 * - Atomically writes `data/nginx-virtual-patches.conf` (valid in Nginx `server {}` / `location {}`).
 */

import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

export const ALLOWED_PATCH_TARGETS = new Set(['URI', 'ARGS', 'HEADER', 'USER_AGENT'])

export const CURATED_VIRTUAL_PATCH_TEMPLATES = [
  {
    ruleKey: 'vp-cve-2025-29927',
    cveId: 'CVE-2025-29927',
    ecosystem: 'NODEJS',
    title: 'Node.js / Next.js x-middleware-subrequest 驗證繞過入口阻斷',
    severity: 'CRITICAL',
    matchTarget: 'HEADER',
    headerName: 'x-middleware-subrequest',
    matchRegex: '',
    layer1Pattern: '(x-middleware-subrequest|middleware:middleware)',
    rationaleZh:
      '外部正常瀏覽器請求絕不會攜帶內部框架標頭 x-middleware-subrequest；於 Nginx 入口直接攔截可在第 1 毫秒阻斷驗證繞過攻擊。',
    falsePositiveRisk: 'LOW'
  },
  {
    ruleKey: 'vp-cve-2024-4577',
    cveId: 'CVE-2024-4577',
    ecosystem: 'PHP',
    title: 'PHP-CGI 軟連字號參數注入 (%AD-d / allow_url_include) 入口阻斷',
    severity: 'CRITICAL',
    matchTarget: 'URI',
    headerName: '',
    matchRegex: '(%ad-d|allow_url_include|auto_prepend_file)',
    layer1Pattern: '(%ad-d|allow_url_include|auto_prepend_file)',
    rationaleZh:
      '直接於 Nginx 入口比對 $request_uri，第 1 毫秒擋下 PHP-CGI 遠端命令執行參數注入，保護尚未升級的 PHP 環境。',
    falsePositiveRisk: 'LOW'
  },
  {
    ruleKey: 'vp-cve-2017-9841',
    cveId: 'CVE-2017-9841',
    ecosystem: 'PHP',
    title: 'PHPUnit eval-stdin.php / vendor/phpunit 暴露入口阻斷',
    severity: 'CRITICAL',
    matchTarget: 'URI',
    headerName: '',
    matchRegex: '(eval-stdin\\.php|/vendor/phpunit/)',
    layer1Pattern: '(eval-stdin\\.php|vendor/phpunit)',
    rationaleZh:
      '阻斷自動化殭屍網路對暴露 PHPUnit 測試腳本的 RCE 探測，正常用戶不會請求此路徑。',
    falsePositiveRisk: 'LOW'
  },
  {
    ruleKey: 'vp-cve-2018-20062',
    cveId: 'CVE-2018-20062',
    ecosystem: 'PHP',
    title: 'ThinkPHP invokefunction / call_user_func_array 入口阻斷',
    severity: 'CRITICAL',
    matchTarget: 'URI',
    headerName: '',
    matchRegex: '(invokefunction|call_user_func_array|think\\\\app)',
    layer1Pattern: '(invokefunction|call_user_func_array|\\\\think\\\\app)',
    rationaleZh:
      '攔截高頻 ThinkPHP RCE 查詢字串與路徑載荷，於進入 PHP-FPM 前直接回 403。',
    falsePositiveRisk: 'LOW'
  },
  {
    ruleKey: 'vp-cve-2021-3129',
    cveId: 'CVE-2021-3129',
    ecosystem: 'PHP',
    title: 'Laravel Ignition execute-solution / phar:// 入口阻斷',
    severity: 'CRITICAL',
    matchTarget: 'URI',
    headerName: '',
    matchRegex: '(/_ignition/execute-solution|phar://)',
    layer1Pattern: '(/_ignition/execute-solution|phar://)',
    rationaleZh:
      '即使線上 PHP 應用誤開除錯模式，仍可在 Nginx 入口直接攔截 Ignition RCE 端點與 phar 反序列化路徑。',
    falsePositiveRisk: 'LOW'
  },
  {
    ruleKey: 'vp-cve-2024-21096-mysql',
    cveId: 'CVE-2024-21096-MYSQL',
    ecosystem: 'MYSQL',
    title: 'MySQL LOAD_FILE / INTO OUTFILE / information_schema 查詢入口阻斷',
    severity: 'CRITICAL',
    matchTarget: 'ARGS',
    headerName: '',
    matchRegex: '(load_file\\(|into[\\s+%20]+outfile|into[\\s+%20]+dumpfile|information_schema\\.tables)',
    layer1Pattern: '(load_file\\s*\\(|into\\s+(out|dump)file|information_schema\\.tables)',
    rationaleZh:
      '於 Nginx 入口直接攔截 URL 查詢參數中的 MySQL 讀檔、寫馬與拖庫特徵，不讓惡意 SQL 觸及後端。',
    falsePositiveRisk: 'LOW'
  },
  {
    ruleKey: 'vp-cve-2024-3400-probe',
    cveId: 'CVE-2024-3400-PROBE',
    ecosystem: 'NGINX',
    title: '雲端 Metadata / 資料庫備份檔 (.sql / .sql.gz) 與敏感隱藏檔入口阻斷',
    severity: 'HIGH',
    matchTarget: 'URI',
    headerName: '',
    matchRegex: '(169\\.254\\.169\\.254|/latest/meta-data|backup\\.sql|\\.sql\\.gz|/\\.env|/\\.git/)',
    layer1Pattern: '(169\\.254\\.169\\.254|/latest/meta-data|backup\\.sql|\\.sql\\.gz)',
    rationaleZh:
      '於入口封鎖常見 SSRF 雲端憑證探測、資料庫備份下載與 .env/.git 密鑰探測。',
    falsePositiveRisk: 'LOW'
  }
]

export function sanitizeHeaderName(raw = '') {
  const cleaned = String(raw || '').trim().toLowerCase()
  if (!cleaned) return ''
  if (!/^[a-z0-9-]{2,48}$/.test(cleaned)) return null
  return cleaned
}

/**
 * Strictly validate a regex intended for Nginx `~* "..."` directives.
 * Blocks quotes, semicolons, braces, newlines, control chars, and ReDoS nested quantifiers.
 */
export function validateSafeNginxRegex(pattern = '') {
  const raw = String(pattern || '').trim()
  if (!raw) return { ok: true, pattern: '' }
  if (raw.length > 220) {
    return { ok: false, error: '正則長度不可超過 220 字元。' }
  }
  if (/["';{}\r\n\x00-\x1f`]/.test(raw)) {
    return { ok: false, error: '偵測正則不可包含引號、分號、大括號、換行或反引號（防止 Nginx 設定注入）。' }
  }
  if (/\([^)]*(?<!\\)[+*][^)]*\)[+*]/.test(raw)) {
    return { ok: false, error: '正則包含潛在 ReDoS 巢狀量詞，已拒絕編譯。' }
  }
  try {
    // Also verify valid JS RegExp for Layer-1 dry-run & testing
    new RegExp(raw, 'i')
  } catch {
    return { ok: false, error: '正則語法無效，無法編譯。' }
  }
  return { ok: true, pattern: raw }
}

/**
 * Deterministically compile a structured virtual patch into a single safe Nginx `server`-context line.
 */
export function compileVirtualPatchNginx(spec = {}) {
  const target = String(spec.matchTarget || 'URI').trim().toUpperCase()
  if (!ALLOWED_PATCH_TARGETS.has(target)) {
    return { ok: false, error: `不支援的 matchTarget：${target}（僅允許 URI / ARGS / HEADER / USER_AGENT）。` }
  }

  const regexCheck = validateSafeNginxRegex(spec.matchRegex || '')
  if (!regexCheck.ok) {
    return { ok: false, error: regexCheck.error }
  }
  const safeRegex = regexCheck.pattern

  if (target === 'HEADER') {
    const hdr = sanitizeHeaderName(spec.headerName)
    if (!hdr) {
      return { ok: false, error: 'HEADER 模式必須提供合法的標頭名稱（僅限英文、數字與連字號）。' }
    }
    const nginxVar = `$http_${hdr.replace(/-/g, '_')}`
    const line = safeRegex
      ? `if (${nginxVar} ~* "${safeRegex}") { return 403; }`
      : `if (${nginxVar} != "") { return 403; }`
    return { ok: true, nginxSnippet: line, nginxVar, normalizedTarget: target, headerName: hdr, safeRegex }
  }

  if (!safeRegex) {
    return { ok: false, error: `${target} 模式必須提供非空的偵測正則。` }
  }

  const varMap = {
    URI: '$request_uri',
    ARGS: '$args',
    USER_AGENT: '$http_user_agent'
  }
  const nginxVar = varMap[target]
  const line = `if (${nginxVar} ~* "${safeRegex}") { return 403; }`
  return { ok: true, nginxSnippet: line, nginxVar, normalizedTarget: target, headerName: '', safeRegex }
}

export function buildPatchTriTransparent(spec = {}) {
  const target = String(spec.matchTarget || 'URI').toUpperCase()
  const cveId = String(spec.cveId || 'CUSTOM')
  const risk = String(spec.falsePositiveRisk || 'LOW').toUpperCase()
  return {
    self: `本虛擬補丁針對 ${cveId}（${spec.ecosystem || 'WEB'}）於 Nginx 入口比對 ${target}；能於第 1 毫秒阻斷對應特徵封包，但無法永久取代底層套件安全升級。`,
    partner: `預估誤殺風險：${risk}。規則預設保持 DRAFT 狀態，須經 0 號節點（人類管理員）檢視並核准後才會寫入 Nginx；隨時可一鍵停用或清空回滾。`,
    environment: `僅輸出至獨立檔案 data/nginx-virtual-patches.conf，不修改任何業務程式碼，重載前強制經 nginx -t 語法驗證。`
  }
}

/**
 * Dry-run test a simulated HTTP request against a list of virtual patch rules.
 */
export function evaluateVirtualPatchesOnRequest(req = {}, rules = []) {
  const uri = String(req.uri || req.path || '/')
  const args = String(
    req.args !== undefined
      ? req.args
      : uri.includes('?')
        ? uri.slice(uri.indexOf('?') + 1)
        : ''
  )
  const userAgent = String(req.userAgent || '')
  const rawHeaders = req.headers && typeof req.headers === 'object' ? req.headers : {}
  const headers = {}
  for (const [k, v] of Object.entries(rawHeaders)) {
    headers[String(k).toLowerCase()] = String(v ?? '')
  }

  const matched = []
  for (const rule of rules) {
    if (rule.status !== 'ACTIVE') continue
    const target = String(rule.matchTarget || 'URI').toUpperCase()
    const regex = rule.matchRegex ? new RegExp(rule.matchRegex, 'i') : null
    let hit = false

    if (target === 'HEADER') {
      const hdrKey = String(rule.headerName || '').toLowerCase()
      const val = headers[hdrKey] || ''
      hit = val !== '' && (!regex || regex.test(val))
    } else if (target === 'URI') {
      hit = Boolean(regex && regex.test(uri))
    } else if (target === 'ARGS') {
      hit = Boolean(regex && regex.test(args))
    } else if (target === 'USER_AGENT') {
      hit = Boolean(regex && regex.test(userAgent))
    }

    if (hit) {
      matched.push({
        ruleKey: rule.ruleKey,
        cveId: rule.cveId,
        title: rule.title,
        severity: rule.severity,
        nginxSnippet: rule.nginxSnippet
      })
    }
  }

  return {
    blocked: matched.length > 0,
    httpStatus: matched.length > 0 ? 403 : 200,
    matched
  }
}

function atomicWriteFile(filePath, content) {
  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : null
  if (existing === content) return false
  const tmpFile = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`
  try {
    fs.writeFileSync(tmpFile, content, 'utf8')
    try {
      fs.renameSync(tmpFile, filePath)
    } catch {
      fs.writeFileSync(filePath, content, 'utf8')
    }
  } finally {
    if (fs.existsSync(tmpFile)) {
      try {
        fs.unlinkSync(tmpFile)
      } catch {
        // ignore
      }
    }
  }
  return true
}

/**
 * Guardrail for real PHP sites: never include overly broad `.php?` matchers that would
 * break legitimate dynamic PHP URLs like `index.php?id=123`.
 */
export function isRiskyForPhpSites(rule = {}) {
  const regex = String(rule?.matchRegex || '')
  return /\\\.php\\\?/i.test(regex)
}

function renderVirtualPatchFile(headerTitle, compiledEntries) {
  const bodyLines = []
  for (const entry of compiledEntries) {
    bodyLines.push(`# [${entry.ecosystem}] ${entry.safeComment}`)
    bodyLines.push(entry.nginxSnippet)
  }
  return [
    `# Light Shield Phase 1 · ${headerTitle} (DO NOT EDIT MANUALLY)`,
    '# Include inside target site `server { ... }` block (or aaPanel `extension/` folder), NOT in `http {}`.',
    `# Active Node-0-approved virtual patches: ${compiledEntries.length}`,
    ...bodyLines,
    ''
  ].join('\n')
}

/**
 * Atomically render 3 synchronized Nginx virtual patch files from ACTIVE rules:
 * 1. `data/nginx-virtual-patches.conf`         (All active rules — backward compatible)
 * 2. `data/nginx-virtual-patches-nodejs.conf`  (Node.js / Nuxt sites — all active rules + PHP scanner traps)
 * 3. `data/nginx-virtual-patches-php.conf`     (PHP / Web sites — PHP/MySQL/Nginx rules, excluding Node-only & `.php?` footguns)
 */
export function syncNginxVirtualPatchesFile(rules = [], dataDir = path.resolve(process.cwd(), 'data')) {
  fs.mkdirSync(dataDir, { recursive: true })
  const filePath = path.join(dataDir, 'nginx-virtual-patches.conf')
  const nodejsFilePath = path.join(dataDir, 'nginx-virtual-patches-nodejs.conf')
  const phpFilePath = path.join(dataDir, 'nginx-virtual-patches-php.conf')

  const compiledAll = []
  for (const rule of rules) {
    if (rule?.status !== 'ACTIVE') continue
    const compiled = compileVirtualPatchNginx(rule)
    if (!compiled.ok) continue
    const ecosystem = String(rule.ecosystem || 'WEB').toUpperCase()
    const safeComment = String(`${rule.cveId} - ${rule.title || ''}`).replace(/[\r\n]/g, ' ').slice(0, 120)
    compiledAll.push({
      ruleKey: rule.ruleKey,
      ecosystem,
      safeComment,
      nginxSnippet: compiled.nginxSnippet,
      riskyForPhp: isRiskyForPhpSites(rule)
    })
  }

  // Node.js / Nuxt sites can safely run all rules (blocking PHP scanner probes at the edge is a bonus)
  const compiledNodejs = compiledAll
  // PHP / Web sites skip NODEJS-only rules and any broad `\.php\?` pattern that could break normal PHP query URLs
  const compiledPhp = compiledAll.filter((r) => r.ecosystem !== 'NODEJS' && !r.riskyForPhp)

  const content = renderVirtualPatchFile('Auto-generated Nginx Virtual Patches (ALL)', compiledAll)
  const nodejsContent = renderVirtualPatchFile('Auto-generated Nginx Virtual Patches (NODEJS / NUXT)', compiledNodejs)
  const phpContent = renderVirtualPatchFile('Auto-generated Nginx Virtual Patches (PHP / WEB SAFE)', compiledPhp)

  const changedAll = atomicWriteFile(filePath, content)
  const changedNode = atomicWriteFile(nodejsFilePath, nodejsContent)
  const changedPhp = atomicWriteFile(phpFilePath, phpContent)

  return {
    filePath,
    files: {
      all: filePath,
      nodejs: nodejsFilePath,
      php: phpFilePath
    },
    counts: {
      all: compiledAll.length,
      nodejs: compiledNodejs.length,
      php: compiledPhp.length
    },
    changed: changedAll || changedNode || changedPhp,
    activeCount: compiledAll.length,
    activeRuleKeys: compiledAll.map((r) => r.ruleKey),
    content
  }
}

/**
 * Ask Dify AI (or fall back to curated/heuristic generator) to draft a structured virtual patch for a CVE.
 */
export async function generateVirtualPatchDraft(cveRecord, difyConfig = {}) {
  const cveId = String(cveRecord?.cveId || '').trim()
  const ecosystem = String(cveRecord?.ecosystem || 'OTHER').toUpperCase()
  const curated = CURATED_VIRTUAL_PATCH_TEMPLATES.find(
    (t) => t.cveId.toUpperCase() === cveId.toUpperCase()
  )
  if (curated) {
    const compiled = compileVirtualPatchNginx(curated)
    return {
      ...curated,
      status: 'DRAFT',
      nginxSnippet: compiled.ok ? compiled.nginxSnippet : '',
      triTransparent: buildPatchTriTransparent(curated),
      aiProvider: 'curated-verified-template'
    }
  }

  // Try Dify AI to draft a structured JSON virtual patch if configured
  const apiUrl = String(difyConfig.difyApiUrl || '').replace(/\/+$/, '')
  const apiKey = String(difyConfig.difyApiKey || '').trim()
  const mode = String(difyConfig.difyMode || 'chat').toLowerCase()

  if (apiUrl && apiKey) {
    const prompt = [
      '你是 Light Shield 虛擬補丁架構師。請依據以下 CVE 資訊，輸出一段嚴格的 JSON 物件（不要其他文字），用來產生安全的 Nginx 入口虛擬補丁：',
      '欄位：{"matchTarget":"URI|ARGS|HEADER|USER_AGENT","headerName":"","matchRegex":"安全精準正則(禁止引號分號大括號)","falsePositiveRisk":"LOW|MEDIUM|HIGH","rationaleZh":"簡短中文說明"}',
      `CVE: ${cveId}`,
      `Ecosystem: ${ecosystem}`,
      `Title: ${cveRecord?.title || ''}`,
      `Description: ${String(cveRecord?.descriptionZh || '').slice(0, 600)}`,
      `Existing detectionPattern: ${cveRecord?.detectionPattern || '(none)'}`
    ].join('\n')

    try {
      const endpoint = mode === 'chat' ? `${apiUrl}/chat-messages` : `${apiUrl}/workflows/run`
      const body =
        mode === 'chat'
          ? { inputs: { ip: 'virtual-patch', method: 'CVE', path: cveId, payload: prompt, matched_rules: ecosystem }, query: prompt, response_mode: 'blocking', user: 'light-shield-vpatch' }
          : { inputs: { ip: 'virtual-patch', method: 'CVE', path: cveId, user_agent: 'vpatch', payload: prompt, matched_rules: ecosystem, rate_count: '1' }, response_mode: 'blocking', user: 'light-shield-vpatch' }

      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), 12_000)
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal
      })
      clearTimeout(timer)
      if (resp.ok) {
        const data = await resp.json()
        const text = String(data?.answer || data?.data?.outputs?.summary || data?.data?.outputs?.text || '')
        const jsonMatch = text.match(/\{[\s\S]*\}/)
        if (jsonMatch) {
          const parsed = JSON.parse(jsonMatch[0])
          const candidate = {
            ruleKey: `vp-${cveId.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`.slice(0, 72),
            cveId,
            ecosystem,
            title: String(cveRecord?.title || `${ecosystem} ${cveId} 虛擬補丁`).slice(0, 220),
            severity: String(cveRecord?.severity || 'HIGH').toUpperCase(),
            matchTarget: String(parsed.matchTarget || 'URI').toUpperCase(),
            headerName: String(parsed.headerName || ''),
            matchRegex: String(parsed.matchRegex || ''),
            layer1Pattern: String(parsed.matchRegex || ''),
            rationaleZh: String(parsed.rationaleZh || '由 Dify AI 依 CVE 描述擬定之入口虛擬補丁草案，請 0 號節點檢視後核准。'),
            falsePositiveRisk: ['LOW', 'MEDIUM', 'HIGH'].includes(String(parsed.falsePositiveRisk || '').toUpperCase())
              ? String(parsed.falsePositiveRisk).toUpperCase()
              : 'MEDIUM'
          }
          const compiled = compileVirtualPatchNginx(candidate)
          if (compiled.ok) {
            return {
              ...candidate,
              status: 'DRAFT',
              nginxSnippet: compiled.nginxSnippet,
              triTransparent: buildPatchTriTransparent(candidate),
              aiProvider: `dify-${mode}`
            }
          }
        }
      }
    } catch {
      // fall through cleanly to deterministic heuristic draft
    }
  }

  // Deterministic heuristic fallback using existing detectionPattern or safe conservative pattern
  const existingPattern = String(cveRecord?.detectionPattern || '').trim()
  const fallbackPattern =
    existingPattern && validateSafeNginxRegex(existingPattern).ok
      ? existingPattern
      : ecosystem === 'PHP'
        ? '(php://|phar://|eval-stdin\\.php|auto_prepend_file)'
        : ecosystem === 'MYSQL'
          ? '(load_file\\(|into[\\s+%20]+outfile|information_schema)'
          : ecosystem === 'NODEJS'
            ? '(__proto__|constructor\\[prototype\\]|x-middleware-subrequest)'
            : '(\\.\\./\\.\\./|/\\.env|/\\.git/)'

  const fallbackSpec = {
    ruleKey: `vp-${cveId.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`.slice(0, 72),
    cveId,
    ecosystem,
    title: String(cveRecord?.title || `${ecosystem} ${cveId} 虛擬補丁`).slice(0, 220),
    severity: String(cveRecord?.severity || 'HIGH').toUpperCase(),
    matchTarget: 'URI',
    headerName: '',
    matchRegex: fallbackPattern,
    layer1Pattern: fallbackPattern,
    rationaleZh: existingPattern
      ? '依據此漏洞既有的偵測特徵自動編譯為 Nginx 入口虛擬補丁草案，請 0 號節點確認無誤殺風險後核准。'
      : '此 NVD 漏洞未附明確 exploit 簽名，系統已依生態系提供保守基準草案，建議 0 號節點核對實際路徑或調整正則後再核准。',
    falsePositiveRisk: existingPattern ? 'LOW' : 'MEDIUM'
  }
  const compiled = compileVirtualPatchNginx(fallbackSpec)
  return {
    ...fallbackSpec,
    status: 'DRAFT',
    nginxSnippet: compiled.ok ? compiled.nginxSnippet : '',
    triTransparent: buildPatchTriTransparent(fallbackSpec),
    aiProvider: 'local-heuristic-draft'
  }
}

/**
 * Match an incoming intrusion alert (method, path, category, cveId) to the exact
 * safe Nginx virtual patch rule that defends against it.
 */
export function matchVirtualPatchForIntrusion(intrusion = {}, existingRules = []) {
  const method = String(intrusion.method || 'GET').toUpperCase()
  const reqPath = String(intrusion.path || '/')
  const category = String(intrusion.category || '')
  const cveId = String(intrusion.cveId || '').trim().toUpperCase()
  const payload = String(intrusion.payload || '')
  const hay = `${cveId} ${category} ${reqPath} ${payload}`.toLowerCase()

  // Honest boundary: SSH (Port 22) does not pass through Nginx HTTP virtual patches
  if (method === 'SSH' || /^\/ssh\b/i.test(reqPath) || /\bssh\b.*brute|linux-ssh/i.test(hay)) {
    return {
      supported: false,
      ruleKey: '',
      cveId: '',
      ecosystem: 'SSH',
      title: 'SSH 埠口連線（不經過 Nginx HTTP）',
      nginxSnippet: '',
      reasonZh: 'SSH（Port 22）不經過 Nginx 虛擬補丁，請直接按「封鎖 IP」並於 aaPanel 防火牆將 SSH 埠收窄至白名單 IP。',
      reasonEn: 'SSH (Port 22) bypasses Nginx HTTP virtual patches. Ban the IP directly and restrict SSH port access in aaPanel Firewall.'
    }
  }

  // 1. Exact ruleKey or CVE match in existing rules or curated templates
  const pool = [...(Array.isArray(existingRules) ? existingRules : []), ...CURATED_VIRTUAL_PATCH_TEMPLATES]
  if (cveId) {
    const exact = pool.find((r) => String(r?.cveId || '').toUpperCase() === cveId)
    if (exact) {
      const compiled = compileVirtualPatchNginx(exact)
      if (compiled.ok) {
        return {
          supported: true,
          rule: exact,
          ruleKey: exact.ruleKey,
          cveId: exact.cveId,
          ecosystem: exact.ecosystem || 'WEB',
          title: exact.title,
          nginxSnippet: compiled.nginxSnippet,
          reasonZh: exact.rationaleZh || '精準對應本次入侵漏洞之 Nginx 入口阻斷規則。',
          reasonEn: `Matches ${exact.cveId} directly at the Nginx edge (HTTP 403).`
        }
      }
    }
  }

  // 2. Signature / vector match against curated verified virtual patch templates
  const findTemplate = (key) => {
    const fromExisting = (Array.isArray(existingRules) ? existingRules : []).find((r) => r?.ruleKey === key)
    return fromExisting || CURATED_VIRTUAL_PATCH_TEMPLATES.find((t) => t.ruleKey === key) || null
  }

  let matchedTpl = null
  if (/x-middleware-subrequest|29927|node-bypass|middleware/.test(hay)) {
    matchedTpl = findTemplate('vp-cve-2025-29927')
  } else if (/%ad-d|allow_url_include|auto_prepend_file|4577|rce-php|php-cgi/.test(hay)) {
    matchedTpl = findTemplate('vp-cve-2024-4577')
  } else if (/eval-stdin|phpunit|9841/.test(hay)) {
    matchedTpl = findTemplate('vp-cve-2017-9841')
  } else if (/invokefunction|call_user_func_array|think\\app|20062/.test(hay)) {
    matchedTpl = findTemplate('vp-cve-2018-20062')
  } else if (/_ignition|phar:\/\/|3129/.test(hay)) {
    matchedTpl = findTemplate('vp-cve-2021-3129')
  } else if (/load_file|outfile|dumpfile|information_schema|union\s+select|sqli|mysql|sql/.test(hay)) {
    matchedTpl = findTemplate('vp-cve-2024-21096-mysql')
  } else if (/169\.254\.169\.254|meta-data|backup\.sql|\.sql\.gz|\.env|\.git|\.\.\//.test(hay)) {
    matchedTpl = findTemplate('vp-cve-2024-3400-probe')
  }

  if (matchedTpl) {
    const compiled = compileVirtualPatchNginx(matchedTpl)
    if (compiled.ok) {
      return {
        supported: true,
        rule: matchedTpl,
        ruleKey: matchedTpl.ruleKey,
        cveId: matchedTpl.cveId,
        ecosystem: matchedTpl.ecosystem || 'WEB',
        title: matchedTpl.title,
        nginxSnippet: compiled.nginxSnippet,
        reasonZh: matchedTpl.rationaleZh || '可直接於 Nginx 入口第 1 毫秒攔截此類攻擊載荷。',
        reasonEn: `Blocks this attack signature (${matchedTpl.cveId}) at the Nginx edge with HTTP 403.`
      }
    }
  }

  // 3. Fallback: check if any existing stored rule regex hits this path
  for (const r of existingRules || []) {
    const compiled = compileVirtualPatchNginx(r)
    if (!compiled.ok || !r.matchRegex) continue
    try {
      if (new RegExp(r.matchRegex, 'i').test(reqPath)) {
        return {
          supported: true,
          rule: r,
          ruleKey: r.ruleKey,
          cveId: r.cveId,
          ecosystem: r.ecosystem || 'WEB',
          title: r.title,
          nginxSnippet: compiled.nginxSnippet,
          reasonZh: r.rationaleZh || '符合現有虛擬補丁特徵，可直接核准啟用。',
          reasonEn: `Matched stored virtual patch rule ${r.cveId}.`
        }
      }
    } catch {
      // ignore invalid regex
    }
  }

  // 4. Generic safe edge probe fallback (protects .env/.git/backup/metadata)
  const genericTpl = findTemplate('vp-cve-2024-3400-probe')
  const compiled = genericTpl ? compileVirtualPatchNginx(genericTpl) : { ok: false, nginxSnippet: '' }
  return {
    supported: Boolean(genericTpl && compiled.ok),
    rule: genericTpl,
    ruleKey: genericTpl?.ruleKey || '',
    cveId: genericTpl?.cveId || 'CVE-2024-3400-PROBE',
    ecosystem: genericTpl?.ecosystem || 'NGINX',
    title: genericTpl?.title || '敏感路徑與憑證探測入口阻斷',
    nginxSnippet: compiled.nginxSnippet || '',
    reasonZh: '此入侵未對應單一既定 CVE，建議啟用基礎敏感入口防護並至「虛擬補丁護盾」自訂專屬正則。',
    reasonEn: 'Enable baseline edge protection now or customize a dedicated regex rule in Virtual Patch Shield.'
  }
}
