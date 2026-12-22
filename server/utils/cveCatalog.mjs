/**
 * Curated high-impact Node.js / PHP / Web / AI vulnerability intelligence catalog
 * plus safe regex compilation & official NIST NVD 2.0 online CVE fetcher.
 */

export const CURATED_VULN_INTEL = [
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
 * Fetch latest real Node.js / PHP CVEs from official NIST NVD 2.0 public API.
 */
export async function fetchLatestNvdCves({ ecosystems = ['NODEJS', 'PHP'], perEcosystem = 6, fetcher = globalThis.fetch } = {}) {
  const keywordMap = {
    NODEJS: 'node.js',
    PHP: 'php',
    NGINX: 'nginx'
  }
  const results = []
  const errors = []

  for (const eco of ecosystems) {
    const kw = keywordMap[eco] || eco.toLowerCase()
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 9000)
    try {
      const pubEnd = new Date()
      const pubStart = new Date(pubEnd.getTime() - 120 * 24 * 60 * 60 * 1000) // recent 120 days
      const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(
        kw
      )}&pubStartDate=${pubStart.toISOString()}&pubEndDate=${pubEnd.toISOString()}&resultsPerPage=${perEcosystem}`
      const resp = await fetcher(url, {
        headers: { 'User-Agent': 'Light-Shield-Security/0.2' },
        signal: controller.signal
      })
      if (!resp.ok) throw new Error(`NVD HTTP ${resp.status}`)
      const data = await resp.json()
      const vulns = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : []
      for (const entry of vulns) {
        const cve = entry?.cve
        if (!cve?.id) continue
        const desc =
          cve.descriptions?.find((d) => d.lang === 'en')?.value ||
          cve.descriptions?.[0]?.value ||
          ''
        const metric =
          cve.metrics?.cvssMetricV31?.[0]?.cvssData ||
          cve.metrics?.cvssMetricV30?.[0]?.cvssData ||
          cve.metrics?.cvssMetricV40?.[0]?.cvssData ||
          null
        const score = typeof metric?.baseScore === 'number' ? metric.baseScore : null
        const sev = String(
          metric?.baseSeverity || (score && score >= 9 ? 'CRITICAL' : score && score >= 7 ? 'HIGH' : 'MEDIUM')
        ).toUpperCase()
        results.push({
          cveId: String(cve.id).slice(0, 64),
          ecosystem: eco,
          title: `${eco} ${cve.id} — ${desc.slice(0, 110)}${desc.length > 110 ? '...' : ''}`,
          severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(sev) ? sev : 'MEDIUM',
          cvssScore: score,
          affectedVersions: `${eco} (詳見 NVD 官方公告)`,
          descriptionZh: desc.slice(0, 1200),
          detectionPattern: '',
          remediationZh: `請核對伺服器 ${eco} 版本並參考 NVD 官方修補公告：https://nvd.nist.gov/vuln/detail/${cve.id}`,
          aiDefenseNoteZh: `來自 NIST NVD 官方同步的 ${eco} 近期漏洞情報，已納入 AI 威脅研判知識庫。`,
          sourceUrl: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
          publishedAt: cve.published || new Date().toISOString(),
          enabled: true
        })
      }
    } catch (err) {
      errors.push(`${eco}: ${err?.message || String(err)}`)
    } finally {
      clearTimeout(timer)
    }
  }

  return { results, errors }
}
