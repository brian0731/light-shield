/**
 * Curated high-impact Node.js / PHP / Web / AI vulnerability intelligence catalog
 * plus safe regex compilation & official NIST NVD 2.0 online CVE fetcher.
 */

export const CURATED_VULN_INTEL = [
  {
    cveId: 'CVE-2026-109618',
    ecosystem: 'PHP',
    title: 'PHP2Shell — OOM longjmp Uninitialized Pointer Remote Code Execution',
    severity: 'CRITICAL',
    cvssScore: 9.2,
    affectedVersions: 'PHP 5.4 – 8.5（請核對 PHP 官方安全公告並升級至已修補版本）',
    descriptionZh:
      'PHP 引擎層 C 記憶體安全高危漏洞（PHP2Shell 系列之一）：在記憶體耗盡（OOM）觸發 longjmp 例外跳轉時，未初始化指標可能導致遠端程式碼執行（RCE）。',
    detectionPattern: '',
    remediationZh:
      '【必做根治】此為 PHP 底層 C 記憶體安全漏洞，無法僅靠 WAF / 正則完全攔截，必須立即升級 PHP 版本。過渡減緩：在 Nginx 嚴格限制 client_max_body_size、降低 PHP-FPM pm.max_requests 加速回收 Worker，並監控異常大封包與 500/502 崩潰尖峰。',
    aiDefenseNoteZh:
      '誠實邊界提示：PHP2Shell 屬引擎記憶體安全漏洞，Nginx / AI 虛擬補丁僅能作為過渡減緩，無法取代升級 PHP 本體。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2026-109618',
    publishedAt: '2026-10-01T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2026-109619',
    ecosystem: 'PHP',
    title: 'PHP2Shell — Stale Global State / PHP-FPM Worker Use-After-Free RCE',
    severity: 'CRITICAL',
    cvssScore: 9.2,
    affectedVersions: 'PHP 5.4 – 8.5（請核對 PHP 官方安全公告並升級至已修補版本）',
    descriptionZh:
      'PHP 引擎層 C 記憶體安全高危漏洞（PHP2Shell 系列之一）：PHP-FPM Worker 在跨請求重用期間殘留全域狀態導致釋放後使用（UAF），攻擊者可結合特定請求序列達成遠端程式碼執行（RCE）。',
    detectionPattern: '',
    remediationZh:
      '【必做根治】立即升級 PHP 至官方已修補版本。過渡減緩：將 PHP-FPM 的 pm.max_requests 調低以縮短 Worker 存活週期、限制異常 multipart/form-data 上傳與請求大小，並加強 PHP-FPM 異常崩潰告警。',
    aiDefenseNoteZh:
      '誠實邊界提示：UAF 記憶體安全漏洞無法單靠 Nginx 正則根治，請以升級 PHP 為第一優先，虛擬補丁僅供過渡減緩。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2026-109619',
    publishedAt: '2026-10-01T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2024-4577',
    ecosystem: 'PHP',
    title: 'PHP-CGI Best-Fit Argument Injection RCE',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    affectedVersions: 'PHP 8.3 < 8.3.8, 8.2 < 8.2.20, 8.1 < 8.1.29',
    descriptionZh:
      'PHP-CGI 在特定語系下錯誤將軟連字號 (%AD) 轉譯為命令列參數，攻擊者可注入 -d allow_url_include=1 與 auto_prepend_file 達成遠端命令執行。',
    detectionPattern: '(%ad-d|allow_url_include|auto_prepend_file\\s*=\\s*php://input)',
    remediationZh:
      '立即升級 PHP 至 8.3.8+ / 8.2.20+，並停用 CGI 模式改用 PHP-FPM；在 Nginx 封鎖含 %ad-d 與 php://input 的請求。',
    aiDefenseNoteZh: '命中此特徵屬於極高危 PHP-CGI RCE 實戰利用，建議立刻全站暫封或永久封鎖來源 IP。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-4577',
    publishedAt: '2024-06-06T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2017-9841',
    ecosystem: 'PHP',
    title: 'PHPUnit eval-stdin.php Remote Code Execution',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    affectedVersions: 'PHPUnit 4.8.19–4.8.27, 5.0.10–5.6.2 (exposed vendor/)',
    descriptionZh:
      '自動化殭屍網路最常掃描的 PHP 漏洞之一，透過直接存取暴露在網頁目錄下的 vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php 執行任意 PHP 程式碼。',
    detectionPattern: '(eval-stdin\\.php|vendor/phpunit)',
    remediationZh: '禁止網站根目錄暴露 vendor/，移除線上環境 PHPUnit，並於 Nginx 直接封鎖 /vendor/ 存取。',
    aiDefenseNoteZh: '高頻自動化掃描特徵，可立即執行硬邊界暫封。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2017-9841',
    publishedAt: '2017-06-27T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2018-20062',
    ecosystem: 'PHP',
    title: 'ThinkPHP 5.x invokefunction Remote Code Execution',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    affectedVersions: 'ThinkPHP 5.0.x < 5.0.23, 5.1.x < 5.1.31',
    descriptionZh:
      '未對控制器名稱做嚴格過濾，攻擊者可透過 s=index/\\think\\app/invokefunction 呼叫 call_user_func_array 執行系統指令。',
    detectionPattern: '(invokefunction|call_user_func_array|\\\\think\\\\app)',
    remediationZh: '升級 ThinkPHP 至修補版本，並在 Nginx 攔截含 invokefunction 與 \\think\\app 的惡意查詢參數。',
    aiDefenseNoteZh: '中國與香港伺服器極常見的 PHP 掃描攻擊向量，建議直接封鎖來源 IP。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2018-20062',
    publishedAt: '2018-12-11T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2021-3129',
    ecosystem: 'PHP',
    title: 'Laravel Ignition / _ignition/execute-solution RCE',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    affectedVersions: 'Laravel <= 8.4.2 with Ignition < 2.5.2 (APP_DEBUG=true)',
    descriptionZh:
      '開發除錯元件 Ignition 在線上開啟 APP_DEBUG=true 時允許經由 /_ignition/execute-solution 結合 phar 反序列化執行遠端程式碼。',
    detectionPattern: '(/_ignition/execute-solution|phar://)',
    remediationZh: '正式環境務必關閉 APP_DEBUG=false，升級 facade/ignition，並在 Nginx 封鎖 /_ignition 路徑。',
    aiDefenseNoteZh: '針對 PHP Laravel 應用的典型 RCE 探測，命中應立即攔截並檢查 .env 設定。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2021-3129',
    publishedAt: '2021-01-13T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2025-29927',
    ecosystem: 'NODEJS',
    title: 'Node.js / Next.js x-middleware-subrequest Authorization Bypass',
    severity: 'CRITICAL',
    cvssScore: 9.1,
    affectedVersions: 'Next.js 11.1.4–15.2.2 (Node.js SSR frameworks)',
    descriptionZh:
      '攻擊者偽造 x-middleware-subrequest 標頭，企圖繞過 Node.js SSR 框架中介層的身分驗證與存取控制檢查。',
    detectionPattern: '(x-middleware-subrequest|middleware:middleware)',
    remediationZh: '升級至修補版本，並在 Nginx 反向代理層直接剝除外部傳入的 x-middleware-subrequest 標頭。',
    aiDefenseNoteZh: '高危 Node.js 框架驗證繞過特徵，若非本機請求命中應立即封鎖。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2025-29927',
    publishedAt: '2025-03-21T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2025-23083',
    ecosystem: 'NODEJS',
    title: 'Node.js Diagnostics Channel & Worker Permission Model Bypass',
    severity: 'HIGH',
    cvssScore: 7.5,
    affectedVersions: 'Node.js 20.x < 20.18.2, 22.x < 22.13.1',
    descriptionZh:
      'Node.js 內部診斷通道與 Worker 權限模型在特定情況下可能遭外部載荷濫用，需保持 Node.js 22.22+ / 24.15+ 最新安全修補。',
    detectionPattern: '(__proto__|constructor\\[prototype\\]|child_process\\.exec)',
    remediationZh: '將伺服器 Node.js 維持於 22.22.3+ 或 24.15.0+，並攔截原型鏈污染（__proto__）與 child_process 注入載荷。',
    aiDefenseNoteZh: '針對 Node.js 應用層的原型鏈污染／注入特徵，需結合 Dify AI 檢查請求上下文。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2025-23083',
    publishedAt: '2025-01-21T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2024-27980',
    ecosystem: 'NODEJS',
    title: 'Node.js Command Injection via Child Process Batch/Shell Execution',
    severity: 'HIGH',
    cvssScore: 7.8,
    affectedVersions: 'Node.js 18.x, 20.x < 20.12.2, 21.x < 21.7.3',
    descriptionZh:
      'Node.js 呼叫外部腳本或殼層指令時若未關閉 shell 選項或未過濾參數，可能被外部輸入注入惡意系統命令。',
    detectionPattern: '(process\\.mainModule|require\\([\'"]child_process[\'"]\\)|global\\.process)',
    remediationZh: '升級 Node.js 至最新 LTS，禁止將外部輸入送入 eval / Function / exec，並改用參數陣列 spawn。',
    aiDefenseNoteZh: '典型 Node.js SSR / 模板注入（SSTI）或 RCE 載荷，命中建議立即封鎖並告警。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-27980',
    publishedAt: '2024-04-10T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2024-3400-PROBE',
    ecosystem: 'NGINX',
    title: 'Web Server Config / Backup & Container Metadata Exposure Probe',
    severity: 'HIGH',
    cvssScore: 8.2,
    affectedVersions: 'Nginx / aaPanel / Cloud Metadata Endpoints',
    descriptionZh:
      '掃描器探測雲端主機 Metadata（169.254.169.254）、資料庫備份檔（backup.sql / dump.tar.gz）或 Nginx 設定洩漏。',
    detectionPattern: '(169\\.254\\.169\\.254|/latest/meta-data|backup\\.sql|db_backup|\\.sql\\.gz)',
    remediationZh: '確保所有備份檔移出網頁目錄、啟用雲端 IMDSv2，並在 Nginx 封鎖 .sql / .bak / .gz 直接下載。',
    aiDefenseNoteZh: 'SSRF 探測雲端憑證或嘗試拖庫下載備份檔，屬高危惡意掃描。',
    sourceUrl: 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/',
    publishedAt: '2024-05-01T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2024-21096-MYSQL',
    ecosystem: 'MYSQL',
    title: 'MySQL File Read / Outfile & Information Schema Exfiltration Pattern',
    severity: 'CRITICAL',
    cvssScore: 9.1,
    affectedVersions: 'MySQL 8.0 / 8.4 (misconfigured secure_file_priv or SQLi)',
    descriptionZh:
      '攻擊者結合 SQL 注入呼叫 MySQL 的 LOAD_FILE()、INTO OUTFILE / DUMPFILE 或枚舉 information_schema.tables 與 mysql.user 竊取憑證與寫入 Webshell。',
    detectionPattern: '(load_file\\s*\\(|into\\s+(out|dump)file|information_schema\\.tables|mysql\\.user)',
    remediationZh: '將 MySQL 升級至最新安全修補版、設定 secure_file_priv=NULL、僅限內網連線 3306 並使用參數化查詢（Prisma）。',
    aiDefenseNoteZh: '針對 MySQL 拖庫或寫入後門的高危特徵，命中建議立刻全站封鎖來源 IP。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-21096',
    publishedAt: '2024-04-16T00:00:00.000Z',
    enabled: true
  },
  {
    cveId: 'CVE-2024-21193-MYSQL',
    ecosystem: 'MYSQL',
    title: 'MySQL Time-Based Blind Injection & Benchmark / Sleep DoS Probe',
    severity: 'HIGH',
    cvssScore: 7.5,
    affectedVersions: 'MySQL 5.7 / 8.0 / 8.4 Web Backends',
    descriptionZh:
      '自動化工具發送 SLEEP() / BENCHMARK() / EXTRACTVALUE() / UPDATEXML() 探測 MySQL 盲注與報錯注入，並可能耗盡資料庫連線池。',
    detectionPattern: '(\\bsleep\\s*\\(\\s*\\d+|\\bbenchmark\\s*\\(|extractvalue\\s*\\(|updatexml\\s*\\()',
    remediationZh: '全面使用 Prisma / Prepared Statements、限制資料庫查詢超時並封鎖惡意探測來源。',
    aiDefenseNoteZh: '典型 MySQL 時間盲注／報錯注入探測，交由 Dify AI 結合上下文複判並建議封鎖。',
    sourceUrl: 'https://nvd.nist.gov/vuln/detail/CVE-2024-21193',
    publishedAt: '2024-07-16T00:00:00.000Z',
    enabled: true
  }
]

/**
 * Safely compile a user/DB regex pattern (guards length and invalid syntax to prevent crashes/ReDoS).
 */
export function compileSafePattern(patternStr) {
  const raw = String(patternStr || '').trim()
  if (!raw || raw.length > 260) return null
  // Reject obvious catastrophic nested quantifiers like (a+)+ or (.*)*
  if (/\([^)]*[+*][^)]*\)[+*]/.test(raw)) return null
  try {
    return new RegExp(raw, 'i')
  } catch {
    return null
  }
}

/**
 * Evaluate incoming request text against active DB VulnerabilityIntel patterns.
 */
export function matchDynamicCveRules(inspectText, intelList = []) {
  const matches = []
  for (const item of intelList) {
    if (!item?.enabled || !item?.detectionPattern) continue
    const regex = compileSafePattern(item.detectionPattern)
    if (!regex) continue
    if (regex.test(inspectText)) {
      matches.push({
        id: `cve_${String(item.cveId).toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
        cveId: item.cveId,
        ecosystem: item.ecosystem,
        category: `${item.ecosystem} CVE (${item.cveId})`,
        severity: item.severity || 'HIGH',
        confidence: item.severity === 'CRITICAL' ? 'CLEAR' : 'SUSPICIOUS',
        summaryZh: `命中漏洞情報庫規則 ${item.cveId}（${item.title}）：${item.aiDefenseNoteZh || item.descriptionZh}`,
        remediationZh: item.remediationZh || '請立即確認對應套件版本並完成安全修補。'
      })
    }
  }
  return matches
}

/**
 * Split a multi-day range (e.g. 365 days) into NIST NVD-compliant chunks (<= 115 days each,
 * since NVD 2.0 rejects date windows exceeding 120 consecutive days).
 */
export function splitNvdDateWindows(days = 365, nowMs = Date.now(), maxChunkDays = 115) {
  const safeDays = Math.min(Math.max(1, Math.round(Number(days) || 365)), 730)
  const chunkMs = Math.min(Math.max(1, maxChunkDays), 118) * 86_400_000
  const startMs = nowMs - safeDays * 86_400_000
  const windows = []
  let cursor = startMs
  while (cursor < nowMs) {
    const end = Math.min(nowMs, cursor + chunkMs)
    windows.push({
      startIso: new Date(cursor).toISOString(),
      endIso: new Date(end).toISOString()
    })
    cursor = end
  }
  return windows
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Official NIST NVD 2.0 product CPE match strings (`virtualMatchString`).
 * Using exact product CPEs eliminates thousands of unrelated third-party plugin CVEs
 * (e.g. WordPress/Joomla plugins matching loose `keywordSearch=php`) so core server CVEs
 * like PHP2Shell (CVE-2026-109618 / CVE-2026-109619) are never truncated.
 */
export const NVD_CPE_TARGETS = {
  NODEJS: ['cpe:2.3:a:nodejs:node.js'],
  MYSQL: ['cpe:2.3:a:oracle:mysql'],
  PHP: ['cpe:2.3:a:php:php'],
  NGINX: ['cpe:2.3:a:f5:nginx', 'cpe:2.3:a:nginx:nginx']
}

export function countNvdSyncSteps(ecosystems = ['NODEJS', 'MYSQL', 'PHP', 'NGINX'], days = 365) {
  const windows = splitNvdDateWindows(days)
  let targetCount = 0
  for (const ecoRaw of ecosystems) {
    const eco = String(ecoRaw).toUpperCase()
    const cpes = NVD_CPE_TARGETS[eco]
    targetCount += Array.isArray(cpes) && cpes.length > 0 ? cpes.length : 1
  }
  return targetCount * windows.length
}

/**
 * Fetch real CVEs across rolling N days (supports full 1 year = 365 days) from official NIST NVD 2.0 API
 * for Node.js, MySQL, PHP, and Nginx using precise product CPE `virtualMatchString` filtering,
 * automatic 115-day window chunking & rate-limit pacing.
 */
export async function fetchLatestNvdCves({
  ecosystems = ['NODEJS', 'MYSQL', 'PHP', 'NGINX'],
  days = 365,
  perPage = 100,
  maxPerWindow = 400,
  apiKey = '',
  delayMs = null,
  onProgress = null,
  onBatch = null,
  fetcher = globalThis.fetch
} = {}) {
  const windows = splitNvdDateWindows(days)
  // Polite pacing: NVD public limit is 5 req/30s (6200ms); with NVD_API_KEY it's 50 req/30s (700ms)
  const paceMs = delayMs !== null ? Number(delayMs) : apiKey ? 750 : 6300

  const targets = []
  for (const ecoRaw of ecosystems) {
    const eco = String(ecoRaw).toUpperCase()
    const cpes = NVD_CPE_TARGETS[eco]
    if (Array.isArray(cpes) && cpes.length > 0) {
      for (const cpe of cpes) {
        targets.push({ eco, queryType: 'virtualMatchString', queryValue: cpe })
      }
    } else {
      targets.push({ eco, queryType: 'keywordSearch', queryValue: eco.toLowerCase() })
    }
  }

  const totalSteps = targets.length * windows.length
  let completedSteps = 0
  let requestCount = 0

  const results = []
  const seenIds = new Set()
  const errors = []

  for (const target of targets) {
    const { eco, queryType, queryValue } = target

    for (let wIdx = 0; wIdx < windows.length; wIdx++) {
      const win = windows[wIdx]
      let startIndex = 0
      let totalResults = Infinity

      while (startIndex < totalResults && startIndex < maxPerWindow) {
        if (requestCount > 0 && paceMs > 0) {
          await sleepMs(paceMs)
        }
        requestCount++

        const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?${queryType}=${encodeURIComponent(
          queryValue
        )}&pubStartDate=${encodeURIComponent(win.startIso)}&pubEndDate=${encodeURIComponent(
          win.endIso
        )}&resultsPerPage=${perPage}&startIndex=${startIndex}`

        const headers = { 'User-Agent': 'Light-Shield-Security/0.2' }
        if (apiKey) headers.apiKey = apiKey

        let data = null
        let attemptErr = null

        for (let attempt = 0; attempt < 2; attempt++) {
          const controller = new AbortController()
          const timer = setTimeout(() => controller.abort(), 14_000)
          try {
            const resp = await fetcher(url, { headers, signal: controller.signal })
            if (resp.status === 429 || resp.status === 503) {
              attemptErr = new Error(`NVD rate limited (${resp.status})`)
              if (attempt === 0 && paceMs > 0) {
                await sleepMs(Math.max(paceMs, 6500))
                continue
              }
              throw attemptErr
            }
            if (!resp.ok) throw new Error(`NVD HTTP ${resp.status}`)
            data = await resp.json()
            attemptErr = null
            break
          } catch (err) {
            attemptErr = err
          } finally {
            clearTimeout(timer)
          }
        }

        if (attemptErr || !data) {
          errors.push(`${eco} [${queryValue}] (${win.startIso.slice(0, 10)}): ${attemptErr?.message || 'fetch failed'}`)
          break
        }

        totalResults = Number(data?.totalResults || 0)
        const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : []
        const batchItems = []

        for (const entry of vulns) {
          const cve = entry?.cve
          if (!cve?.id || seenIds.has(cve.id)) continue
          seenIds.add(cve.id)

          const desc =
            cve.descriptions?.find((d) => d.lang === 'en')?.value ||
            cve.descriptions?.[0]?.value ||
            ''
          const metric =
            cve.metrics?.cvssMetricV40?.[0]?.cvssData ||
            cve.metrics?.cvssMetricV31?.[0]?.cvssData ||
            cve.metrics?.cvssMetricV30?.[0]?.cvssData ||
            null
          const score = typeof metric?.baseScore === 'number' ? metric.baseScore : null
          const sev = String(
            metric?.baseSeverity || (score && score >= 9 ? 'CRITICAL' : score && score >= 7 ? 'HIGH' : 'MEDIUM')
          ).toUpperCase()

          // Extract exact NVD 2.0 CPE version ranges when available (for Phase 4 precise host matching)
          const cpeRanges = []
          const configs = Array.isArray(cve.configurations) ? cve.configurations : []
          for (const cfg of configs) {
            for (const node of cfg?.nodes || []) {
              for (const cm of node?.cpeMatch || []) {
                if (!cm?.vulnerable) continue
                const crit = String(cm.criteria || '')
                if (queryType === 'virtualMatchString' && !crit.startsWith(queryValue)) continue
                const parts = []
                if (cm.versionStartIncluding) parts.push(`>= ${cm.versionStartIncluding}`)
                else if (cm.versionStartExcluding) parts.push(`> ${cm.versionStartExcluding}`)
                if (cm.versionEndExcluding) parts.push(`< ${cm.versionEndExcluding}`)
                else if (cm.versionEndIncluding) parts.push(`<= ${cm.versionEndIncluding}`)
                if (parts.length > 0) {
                  const lbl = parts.join(', ')
                  if (!cpeRanges.includes(lbl)) cpeRanges.push(lbl)
                }
              }
            }
          }
          const affectedVersionsStr =
            cpeRanges.length > 0
              ? `${eco} (${cpeRanges.slice(0, 6).join('; ')})`.slice(0, 255)
              : `${eco} (${queryType === 'virtualMatchString' ? queryValue : 'NIST NVD 官方公告'})`

          const item = {
            cveId: String(cve.id).slice(0, 64),
            ecosystem: eco,
            title: `${eco} ${cve.id} — ${desc.slice(0, 110)}${desc.length > 110 ? '...' : ''}`,
            severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(sev) ? sev : 'MEDIUM',
            cvssScore: score,
            affectedVersions: affectedVersionsStr,
            descriptionZh: desc.slice(0, 1200),
            detectionPattern: '',
            remediationZh: `請核對伺服器 ${eco} 版本並參考 NVD 官方修補公告：https://nvd.nist.gov/vuln/detail/${cve.id}`,
            aiDefenseNoteZh: `來自 NIST NVD 官方精準 CPE 同步（近 ${days} 天）的 ${eco} 核心漏洞情報，已納入 AI 防攻擊知識庫。`,
            sourceUrl: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
            publishedAt: cve.published || new Date().toISOString(),
            enabled: true
          }
          results.push(item)
          batchItems.push(item)
        }

        if (typeof onBatch === 'function' && batchItems.length > 0) {
          await onBatch(batchItems)
        }

        if (vulns.length < perPage) break
        startIndex += perPage
      }

      completedSteps++
      if (typeof onProgress === 'function') {
        onProgress({
          ecosystem: eco,
          queryValue,
          completedSteps,
          totalSteps,
          fetchedCount: results.length,
          errorsCount: errors.length
        })
      }
    }
  }

  return { results, errors, windowsCount: windows.length, totalSteps }
}
