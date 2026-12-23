/**
 * Light Shield · Futuristic Red Alert Sound Synthesizer, Bilingual (EN + Cantonese) Voice Announcer,
 * and Context-Aware Intrusion Defense Playbooks.
 *
 * Pure Web Audio API + SpeechSynthesis (zero external audio asset dependencies, instant rollback/mute).
 */

export type AlertLangMode = 'both' | 'yue' | 'en'

export interface DefenseStep {
  code: string
  enTitle: string
  enAction: string
  yueTitle: string
  yueAction: string
}

export interface RecommendedAlertPatch {
  supported: boolean
  ruleKey: string
  cveId: string
  ecosystem: string
  title: string
  nginxSnippet: string
  reasonZh: string
  reasonEn: string
}

export interface IntrusionAlertPayload {
  id: string
  isDrill: boolean
  scenarioKey: string
  ip: string
  geoLabel: string
  geoLat?: number | null
  geoLon?: number | null
  method: string
  path: string
  category: string
  severity: string
  headlineEn: string
  headlineYue: string
  summaryEn: string
  summaryYue: string
  steps: DefenseStep[]
  recommendedPatch: RecommendedAlertPatch
  voiceEn: string
  voiceYue: string
  triggeredAt: string
}

export const INTRUSION_DRILL_SCENARIOS: Array<{
  key: string
  label: string
  ip: string
  geoLabel: string
  geoLat: number
  geoLon: number
  method: string
  path: string
  category: string
  severity: string
}> = [
  {
    key: 'rce-php',
    label: 'PHP / RCE 遠端執行入侵演習',
    ip: '203.0.113.66',
    geoLabel: 'Frankfurt, Germany [DRILL]',
    geoLat: 50.11,
    geoLon: 8.68,
    method: 'POST',
    path: '/index.php?%AD-d+allow_url_include=1',
    category: 'PHP-CGI / RCE 遠端程式碼執行',
    severity: 'CRITICAL'
  },
  {
    key: 'sqli-dump',
    label: 'MySQL 拖庫注入入侵演習',
    ip: '198.51.100.44',
    geoLabel: 'Ashburn, United States [DRILL]',
    geoLat: 39.04,
    geoLon: -77.49,
    method: 'GET',
    path: "/api/items?id=1 UNION SELECT LOAD_FILE('/etc/passwd')",
    category: 'MySQL SQLi 機密資料外洩',
    severity: 'CRITICAL'
  },
  {
    key: 'node-bypass',
    label: 'Node.js / Next.js 驗證繞過演習',
    ip: '192.0.2.88',
    geoLabel: 'Singapore, Singapore [DRILL]',
    geoLat: 1.35,
    geoLon: 103.82,
    method: 'GET',
    path: '/admin (Header: x-middleware-subrequest)',
    category: 'CVE-2025-29927 身分驗證繞過',
    severity: 'CRITICAL'
  },
  {
    key: 'ssh-brute',
    label: 'SSH Root 暴力入侵演習',
    ip: '203.0.113.109',
    geoLabel: 'Tokyo, Japan [DRILL]',
    geoLat: 35.68,
    geoLon: 139.69,
    method: 'SSH',
    path: '/ssh/auth (root brute-force)',
    category: 'Linux SSH 暴力破解入侵',
    severity: 'CRITICAL'
  }
]

function resolveRecommendedPatch(method: string, reqPath: string, category: string): RecommendedAlertPatch {
  const hay = `${method} ${reqPath} ${category}`.toLowerCase()
  if (method.toUpperCase() === 'SSH' || /^\/ssh\b/i.test(reqPath) || /\bssh\b.*brute|linux-ssh/i.test(hay)) {
    return {
      supported: false,
      ruleKey: '',
      cveId: '',
      ecosystem: 'SSH',
      title: 'SSH 埠口連線（不經過 Nginx HTTP 虛擬補丁）',
      nginxSnippet: '',
      reasonZh: 'SSH（Port 22）唔經 Nginx 入口，請直接按下方「封鎖 IP」並於 aaPanel 防火牆將 SSH 埠收窄至管理白名單。',
      reasonEn: 'SSH (Port 22) does not pass through Nginx HTTP virtual patches — ban the IP below and lock down port 22 in aaPanel Firewall.'
    }
  }
  if (/x-middleware-subrequest|29927|node-bypass|middleware/.test(hay)) {
    return {
      supported: true,
      ruleKey: 'vp-cve-2025-29927',
      cveId: 'CVE-2025-29927',
      ecosystem: 'NODEJS',
      title: 'Node.js / Next.js x-middleware-subrequest 驗證繞過入口阻斷',
      nginxSnippet: 'if ($http_x_middleware_subrequest != "") { return 403; }',
      reasonZh: '於 Nginx 第 1 毫秒直接攔截偽造的 x-middleware-subrequest 標頭，保護所有 Node.js / Nuxt 站點。',
      reasonEn: 'Blocks forged x-middleware-subrequest headers at the Nginx edge (HTTP 403) before reaching Node.js.'
    }
  }
  if (/%ad-d|allow_url_include|auto_prepend_file|4577|rce-php|php-cgi/.test(hay)) {
    return {
      supported: true,
      ruleKey: 'vp-cve-2024-4577',
      cveId: 'CVE-2024-4577',
      ecosystem: 'PHP',
      title: 'PHP-CGI 軟連字號參數注入 (%AD-d / allow_url_include) 入口阻斷',
      nginxSnippet: 'if ($request_uri ~* "(%ad-d|allow_url_include|auto_prepend_file)") { return 403; }',
      reasonZh: '第 1 毫秒於 Nginx 入口直接攔截 PHP-CGI RCE 參數注入載荷，同步寫入 Node 與 PHP 安全分流檔。',
      reasonEn: 'Drops PHP-CGI argument injection payloads (%AD-d / allow_url_include) at Nginx edge with HTTP 403.'
    }
  }
  if (/eval-stdin|phpunit|9841/.test(hay)) {
    return {
      supported: true,
      ruleKey: 'vp-cve-2017-9841',
      cveId: 'CVE-2017-9841',
      ecosystem: 'PHP',
      title: 'PHPUnit eval-stdin.php / vendor/phpunit 暴露入口阻斷',
      nginxSnippet: 'if ($request_uri ~* "(eval-stdin\\.php|/vendor/phpunit/)") { return 403; }',
      reasonZh: '直接於入口封鎖 PHPUnit eval-stdin.php RCE 掃描。',
      reasonEn: 'Blocks PHPUnit eval-stdin.php RCE probes at the Nginx edge.'
    }
  }
  if (/invokefunction|call_user_func_array|think\\app|20062/.test(hay)) {
    return {
      supported: true,
      ruleKey: 'vp-cve-2018-20062',
      cveId: 'CVE-2018-20062',
      ecosystem: 'PHP',
      title: 'ThinkPHP invokefunction / call_user_func_array 入口阻斷',
      nginxSnippet: 'if ($request_uri ~* "(invokefunction|call_user_func_array|think\\\\app)") { return 403; }',
      reasonZh: '於進入 PHP-FPM 前直接以 403 擋下 ThinkPHP RCE 查詢載荷。',
      reasonEn: 'Drops ThinkPHP invokefunction RCE payloads before PHP-FPM.'
    }
  }
  if (/_ignition|phar:\/\/|3129/.test(hay)) {
    return {
      supported: true,
      ruleKey: 'vp-cve-2021-3129',
      cveId: 'CVE-2021-3129',
      ecosystem: 'PHP',
      title: 'Laravel Ignition execute-solution / phar:// 入口阻斷',
      nginxSnippet: 'if ($request_uri ~* "(/_ignition/execute-solution|phar://)") { return 403; }',
      reasonZh: '第 1 毫秒攔截 Laravel Ignition 除錯端點與 phar:// 反序列化。',
      reasonEn: 'Blocks Laravel Ignition execute-solution and phar:// exploits at edge.'
    }
  }
  if (/sql|load_file|outfile|dumpfile|information_schema|union\s+select|mysql/.test(hay)) {
    return {
      supported: true,
      ruleKey: 'vp-cve-2024-21096-mysql',
      cveId: 'CVE-2024-21096-MYSQL',
      ecosystem: 'MYSQL',
      title: 'MySQL LOAD_FILE / INTO OUTFILE / information_schema 查詢入口阻斷',
      nginxSnippet: 'if ($args ~* "(load_file\\(|into[\\s+%20]+outfile|into[\\s+%20]+dumpfile|information_schema\\.tables)") { return 403; }',
      reasonZh: '於 Nginx 查詢參數層直接阻斷 MySQL 讀檔、寫馬與拖庫 SQL 特徵，保護全主機 Node 與 PHP 站點。',
      reasonEn: 'Blocks MySQL LOAD_FILE / INTO OUTFILE / information_schema exfiltration queries at the Nginx edge.'
    }
  }
  return {
    supported: true,
    ruleKey: 'vp-cve-2024-3400-probe',
    cveId: 'CVE-2024-3400-PROBE',
    ecosystem: 'NGINX',
    title: '雲端 Metadata / 資料庫備份檔 (.sql) 與 .env / .git 敏感入口阻斷',
    nginxSnippet: 'if ($request_uri ~* "(169\\.254\\.169\\.254|/latest/meta-data|backup\\.sql|\\.sql\\.gz|/\\.env|/\\.git/)") { return 403; }',
    reasonZh: '於入口封鎖常見 .env / .git 密鑰竊取、資料庫備份下載與雲端 Metadata SSRF 探測。',
    reasonEn: 'Blocks .env, .git, backup.sql downloads, and cloud metadata SSRF probes at the Nginx edge.'
  }
}

/**
 * Build large-typography English + Cantonese defense steps tailored to the attack type.
 */
export function buildIntrusionAlertPayload(input: {
  id?: string
  isDrill: boolean
  scenarioKey?: string
  ip: string
  geoLabel?: string
  geoLat?: number | null
  geoLon?: number | null
  method?: string
  path?: string
  category?: string
  severity?: string
}): IntrusionAlertPayload {
  const ip = input.ip || '0.0.0.0'
  const method = input.method || 'GET'
  const reqPath = input.path || '/'
  const category = input.category || '高危入侵威脅'
  const raw = `${category} ${reqPath} ${method}`.toLowerCase()

  let steps: DefenseStep[]
  let summaryEn = `Critical intrusion vector (${category}) targeting ${method} ${reqPath} from ${ip}.`
  let summaryYue = `偵測到來自 ${ip} 嘅高危攻擊（${category}），目標路徑：${method} ${reqPath}。`
  let voiceEn = `Red Alert. Critical intrusion detected from ${ip}. Isolate attacker IP and activate Light Shield virtual patch immediately.`
  let voiceYue = `紅色警報！偵測到高危入侵威脅，請立即封鎖攻擊來源 IP，並啟動光盾虛擬補丁防禦！`

  if (/sql|load_file|outfile|union\s+select|mysql/.test(raw)) {
    steps = [
      {
        code: 'STEP 01',
        yueTitle: '即刻封鎖攻擊 IP 切斷資料庫探測',
        yueAction: `即刻按下方「永久／1小時封鎖」封死 ${ip}，同步寫入全站 Nginx 黑名單，唔好俾佢繼續拖庫！`,
        enTitle: 'BLOCK ATTACKER IP AT NGINX EDGE',
        enAction: `Immediately ban ${ip} (1H or Permanent) and sync full-server Nginx blocklist to stop SQL exfiltration.`
      },
      {
        code: 'STEP 02',
        yueTitle: '確保 MySQL 虛擬補丁同 Prisma 參數化開啟',
        yueAction: '確認「CVE-2024-21096 MySQL 入口阻斷」已啟用（403），並確保 MySQL 3306 只開內網同設 secure_file_priv=NULL。',
        enTitle: 'VERIFY MYSQL VIRTUAL PATCH & ISOLATION',
        enAction: 'Ensure CVE-2024-21096 Nginx virtual patch is ACTIVE (403), restrict port 3306 to internal network, and keep Prisma parameterized queries.'
      },
      {
        code: 'STEP 03',
        yueTitle: '核查慢查詢同敏感帳戶有無異常匯出',
        yueAction: '檢查 MySQL 日誌同 Light Shield 審計鏈，確認無未授權下載或管理員帳號改動，必要時輪換資料庫密碼。',
        enTitle: 'AUDIT DB LOGS & ROTATE CREDENTIALS',
        enAction: 'Inspect MySQL logs and SHA-256 audit chain for data exfiltration; rotate DB credentials if any query succeeded.'
      }
    ]
  } else if (/ssh|brute|auth/.test(raw)) {
    steps = [
      {
        code: 'STEP 01',
        yueTitle: '即刻封鎖爆破 IP 並檢查 SSH 防火牆',
        yueAction: `先將 ${ip} 加入永久封鎖，並喺 aaPanel 安全頁將 SSH 22 埠收窄到只容許你嘅管理白名單 IP！`,
        enTitle: 'ISOLATE SOURCE & LOCK DOWN SSH PORT',
        enAction: `Permanently block ${ip} and restrict SSH port access in aaPanel Firewall strictly to your admin allowlist IP.`
      },
      {
        code: 'STEP 02',
        yueTitle: '停用密碼登入，強制改用 SSH Key',
        yueAction: '檢查 /etc/ssh/sshd_config，設定 PasswordAuthentication no 同 PermitRootLogin prohibit-password。',
        enTitle: 'ENFORCE SSH KEY-ONLY AUTHENTICATION',
        enAction: 'Disable password login in sshd_config (PasswordAuthentication no) and require hardware/ED25519 SSH keys.'
      },
      {
        code: 'STEP 03',
        yueTitle: '即時核對最近登入紀錄',
        yueAction: '執行 last -n 20 同檢查 ~/.ssh/authorized_keys，確認冇任何陌生公鑰或未授權登入紀錄。',
        enTitle: 'VERIFY RECENT LOGINS & AUTHORIZED KEYS',
        enAction: 'Run `last -n 20` and inspect `~/.ssh/authorized_keys` to confirm zero unauthorized shell access.'
      }
    ]
  } else if (/middleware|node|nuxt|next|29927|__proto__/.test(raw)) {
    steps = [
      {
        code: 'STEP 01',
        yueTitle: '即刻封鎖攻擊 IP 並啟動 Node.js 光盾',
        yueAction: `即刻封鎖 ${ip}，同時確認「CVE-2025-29927 x-middleware-subrequest」虛擬補丁已生效，第 1 毫秒回 403！`,
        enTitle: 'BLOCK IP & ENFORCE HEADER VIRTUAL PATCH',
        enAction: `Ban ${ip} now and confirm CVE-2025-29927 header block is ACTIVE in nginx-virtual-patches-nodejs.conf (403 at edge).`
      },
      {
        code: 'STEP 02',
        yueTitle: '檢查站點 extension/ 防重寫掛載',
        yueAction: '確認所有 Node.js 站點（aiecohk / good_price_nuxt / lifebuoy 等）都已掛載 light-shield-vpatch.conf，防止 rebuild 遺失。',
        enTitle: 'CONFIRM REBUILD-SAFE EXTENSION MOUNT',
        enAction: 'Verify all Node.js vhosts load light-shield-vpatch.conf via aaPanel extension/ directory so rebuilds never drop rules.'
      },
      {
        code: 'STEP 03',
        yueTitle: '升級 Node.js 與框架至最新修補版',
        yueAction: '查核 Nuxt / Next.js 與 Node.js 版本並更新，檢查管理員 Session 同 API Token 有冇異常存取。',
        enTitle: 'PATCH RUNTIME & AUDIT ADMIN SESSIONS',
        enAction: 'Upgrade Node.js and SSR frameworks to patched releases and review admin session logs for unauthorized bypass.'
      }
    ]
  } else {
    steps = [
      {
        code: 'STEP 01',
        yueTitle: '即刻一鍵封鎖攻擊 IP・全站切斷連線',
        yueAction: `立即按下方封鎖 ${ip}（1 小時或永久），同步寫入全伺服器 Nginx 黑名單，即刻中斷所有惡意請求！`,
        enTitle: 'ISOLATE & BAN ATTACKER IP IMMEDIATELY',
        enAction: `Block ${ip} (1H or Permanent) right now to sync full-server Nginx deny rules across all hosted sites.`
      },
      {
        code: 'STEP 02',
        yueTitle: '啟動對應 AI 虛擬補丁・第 1 毫秒攔截 403',
        yueAction: '進入「❖ 虛擬補丁護盾」核准相關 CVE 入口規則（PHP 安全版／Node 版自動分流），令同類漏洞載荷觸唔到後端！',
        enTitle: 'ACTIVATE AI VIRTUAL PATCH AT 1ST PACKET',
        enAction: 'Approve matching Nginx Virtual Patch rules (auto-split Node/PHP) so exploit payloads get dropped with 403 before reaching app code.'
      },
      {
        code: 'STEP 03',
        yueTitle: '核查網站目錄與升級 PHP / 系統套件',
        yueAction: '檢查網站目錄有冇異常新建 .php 後門檔、核對 .env 密鑰冇外洩，並安排升級 aaPanel PHP / Node.js 到最新修補版本。',
        enTitle: 'INSPECT FOR WEBSHELLS & UPGRADE RUNTIME',
        enAction: 'Scan web roots for unexpected files, verify .env secrets were not exposed, and upgrade PHP / Node.js to the latest patched build.'
      }
    ]
  }

  const recommendedPatch = resolveRecommendedPatch(method, reqPath, category)

  return {
    id: input.id || `alert_${Date.now()}`,
    isDrill: Boolean(input.isDrill),
    scenarioKey: input.scenarioKey || 'live',
    ip,
    geoLabel: input.geoLabel || '定位追蹤中',
    geoLat: input.geoLat ?? null,
    geoLon: input.geoLon ?? null,
    method,
    path: reqPath,
    category,
    severity: String(input.severity || 'CRITICAL').toUpperCase(),
    headlineEn: input.isDrill
      ? 'RED ALERT DRILL · INTRUSION SIMULATION'
      : 'RED ALERT · CRITICAL INTRUSION DETECTED',
    headlineYue: input.isDrill
      ? '紅色警報演習 · 模擬高危入侵攻防演練'
      : '紅色警報 · 偵測到高危入侵攻擊！',
    summaryEn,
    summaryYue,
    steps,
    recommendedPatch,
    voiceEn: input.isDrill ? `Drill mode. ${voiceEn}` : voiceEn,
    voiceYue: input.isDrill ? `防禦演習開始。${voiceYue}` : voiceYue,
    triggeredAt: new Date().toISOString()
  }
}

let activeAudioCtx: AudioContext | null = null
let sirenLoopTimer: number | null = null
let voiceLoopTimer: number | null = null
let voiceLoopToken = 0
let activeNodes: Array<{ stop?: () => void; disconnect?: () => void }> = []

function getAudioContext(): AudioContext | null {
  if (typeof window === 'undefined') return null
  const Ctor = (window as any).AudioContext || (window as any).webkitAudioContext
  if (!Ctor) return null
  if (!activeAudioCtx || activeAudioCtx.state === 'closed') {
    activeAudioCtx = new Ctor()
  }
  if (activeAudioCtx && activeAudioCtx.state === 'suspended') {
    activeAudioCtx.resume().catch(() => {})
  }
  return activeAudioCtx
}

export function stopVoiceLoop() {
  voiceLoopToken++
  if (voiceLoopTimer !== null && typeof window !== 'undefined') {
    window.clearTimeout(voiceLoopTimer)
    voiceLoopTimer = null
  }
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
    try {
      window.speechSynthesis.cancel()
    } catch {
      // ignore
    }
  }
}

export function stopAlertAudio() {
  if (sirenLoopTimer !== null && typeof window !== 'undefined') {
    window.clearInterval(sirenLoopTimer)
    sirenLoopTimer = null
  }
  for (const node of activeNodes) {
    try {
      node.stop?.()
    } catch {
      // already stopped
    }
    try {
      node.disconnect?.()
    } catch {
      // ignore
    }
  }
  activeNodes = []
  stopVoiceLoop()
}

/**
 * Synthesize a futuristic multi-layered sci-fi Red Alert klaxon burst (2 rhythmic pulses + sub-bass + HUD ping).
 */
export function playRedAlertSiren(pulses = 2) {
  const ctx = getAudioContext()
  if (!ctx) return

  const now = ctx.currentTime + 0.03
  for (let i = 0; i < pulses; i++) {
    const t0 = now + i * 0.78

    // 1. Sub-bass impact pulse
    const subOsc = ctx.createOscillator()
    const subGain = ctx.createGain()
    subOsc.type = 'sine'
    subOsc.frequency.setValueAtTime(92, t0)
    subOsc.frequency.exponentialRampToValueAtTime(42, t0 + 0.32)
    subGain.gain.setValueAtTime(0.001, t0)
    subGain.gain.linearRampToValueAtTime(0.24, t0 + 0.03)
    subGain.gain.exponentialRampToValueAtTime(0.001, t0 + 0.36)
    subOsc.connect(subGain).connect(ctx.destination)
    subOsc.start(t0)
    subOsc.stop(t0 + 0.38)
    activeNodes.push(subOsc, subGain)

    // 2. Futuristic dual-detuned cyber klaxon sweep through resonant low-pass filter
    const filter = ctx.createBiquadFilter()
    filter.type = 'lowpass'
    filter.frequency.setValueAtTime(1400, t0)
    filter.frequency.exponentialRampToValueAtTime(2800, t0 + 0.24)
    filter.frequency.exponentialRampToValueAtTime(900, t0 + 0.56)
    filter.Q.value = 4.5

    const masterGain = ctx.createGain()
    masterGain.gain.setValueAtTime(0.001, t0)
    masterGain.gain.linearRampToValueAtTime(0.14, t0 + 0.05)
    masterGain.gain.setValueAtTime(0.13, t0 + 0.36)
    masterGain.gain.exponentialRampToValueAtTime(0.001, t0 + 0.58)
    filter.connect(masterGain).connect(ctx.destination)

    const oscA = ctx.createOscillator()
    oscA.type = 'sawtooth'
    oscA.frequency.setValueAtTime(480, t0)
    oscA.frequency.exponentialRampToValueAtTime(840, t0 + 0.24)
    oscA.frequency.exponentialRampToValueAtTime(560, t0 + 0.54)
    oscA.connect(filter)
    oscA.start(t0)
    oscA.stop(t0 + 0.6)

    const oscB = ctx.createOscillator()
    oscB.type = 'triangle'
    oscB.frequency.setValueAtTime(486, t0)
    oscB.frequency.exponentialRampToValueAtTime(852, t0 + 0.24)
    oscB.frequency.exponentialRampToValueAtTime(566, t0 + 0.54)
    oscB.connect(filter)
    oscB.start(t0)
    oscB.stop(t0 + 0.6)
    activeNodes.push(oscA, oscB, filter, masterGain)

    // 3. Crisp sci-fi HUD targeting chime at end of each pulse
    const ping = ctx.createOscillator()
    const pingGain = ctx.createGain()
    ping.type = 'sine'
    ping.frequency.setValueAtTime(1560, t0 + 0.44)
    ping.frequency.setValueAtTime(2080, t0 + 0.5)
    pingGain.gain.setValueAtTime(0.001, t0 + 0.44)
    pingGain.gain.linearRampToValueAtTime(0.07, t0 + 0.46)
    pingGain.gain.exponentialRampToValueAtTime(0.001, t0 + 0.62)
    ping.connect(pingGain).connect(ctx.destination)
    ping.start(t0 + 0.44)
    ping.stop(t0 + 0.64)
    activeNodes.push(ping, pingGain)
  }

  // Prune finished references periodically to keep array tiny
  if (activeNodes.length > 60) {
    activeNodes = activeNodes.slice(-30)
  }
}

/**
 * Continuously loop the futuristic Red Alert siren until stopAlertAudio() is called
 * (when IP is blocked AND Virtual Patch is enabled, or Node 0 manually mutes).
 */
export function startRedAlertSirenLoop(intervalMs = 2200) {
  if (typeof window === 'undefined') return
  if (sirenLoopTimer !== null) {
    window.clearInterval(sirenLoopTimer)
    sirenLoopTimer = null
  }
  playRedAlertSiren(2)
  sirenLoopTimer = window.setInterval(() => {
    playRedAlertSiren(2)
  }, Math.max(1500, intervalMs))
}

/**
 * Crisp single confirmation beep when Stage 1 (IP Blocked) finishes while awaiting Stage 2 (Virtual Patch).
 */
export function playStageConfirmPing() {
  const ctx = getAudioContext()
  if (!ctx) return
  const now = ctx.currentTime + 0.02
  const osc = ctx.createOscillator()
  const gain = ctx.createGain()
  osc.type = 'triangle'
  osc.frequency.setValueAtTime(740, now)
  osc.frequency.setValueAtTime(987.77, now + 0.09)
  gain.gain.setValueAtTime(0.001, now)
  gain.gain.linearRampToValueAtTime(0.14, now + 0.02)
  gain.gain.exponentialRampToValueAtTime(0.001, now + 0.34)
  osc.connect(gain).connect(ctx.destination)
  osc.start(now)
  osc.stop(now + 0.36)
}

/**
 * Ascending holographic emerald shield-engaged chime when threat is neutralized.
 */
export function playDefenseEngagedSound() {
  const ctx = getAudioContext()
  if (!ctx) return
  const now = ctx.currentTime + 0.02
  const notes = [523.25, 659.25, 783.99, 1046.5] // C5, E5, G5, C6
  notes.forEach((freq, idx) => {
    const t0 = now + idx * 0.075
    const osc = ctx.createOscillator()
    const gain = ctx.createGain()
    osc.type = 'triangle'
    osc.frequency.setValueAtTime(freq, t0)
    gain.gain.setValueAtTime(0.001, t0)
    gain.gain.linearRampToValueAtTime(0.12, t0 + 0.02)
    gain.gain.exponentialRampToValueAtTime(0.001, t0 + 0.42)
    osc.connect(gain).connect(ctx.destination)
    osc.start(t0)
    osc.stop(t0 + 0.45)
  })
}

function pickBestVoice(voices: SpeechSynthesisVoice[], langPrefixes: string[]) {
  for (const prefix of langPrefixes) {
    const lower = prefix.toLowerCase()
    const found = voices.find((v) => v.lang.toLowerCase().startsWith(lower))
    if (found) return found
  }
  return null
}

/**
 * Speak short tactical voice alerts in Cantonese (zh-HK) and/or English via browser SpeechSynthesis.
 */
export function speakBilingualAlert(
  payload: Pick<IntrusionAlertPayload, 'voiceEn' | 'voiceYue'>,
  langMode: AlertLangMode = 'both'
) {
  if (typeof window === 'undefined' || !('speechSynthesis' in window)) return
  try {
    const synth = window.speechSynthesis
    synth.cancel()
    const voices = synth.getVoices?.() || []

    const queue: Array<{ text: string; lang: string; prefixes: string[]; rate: number }> = []
    if (langMode === 'both' || langMode === 'yue') {
      queue.push({
        text: payload.voiceYue,
        lang: 'zh-HK',
        prefixes: ['zh-hk', 'yue', 'zh-tw', 'zh'],
        rate: 1.06
      })
    }
    if (langMode === 'both' || langMode === 'en') {
      queue.push({
        text: payload.voiceEn,
        lang: 'en-US',
        prefixes: ['en-us', 'en-gb', 'en'],
        rate: 1.04
      })
    }

    for (const item of queue) {
      const utter = new SpeechSynthesisUtterance(item.text)
      utter.lang = item.lang
      utter.rate = item.rate
      utter.pitch = 1.0
      const voice = pickBestVoice(voices, item.prefixes)
      if (voice) utter.voice = voice
      synth.speak(utter)
    }
  } catch {
    // non-fatal if browser blocks or lacks speech synthesis
  }
}

/**
 * Continuously loop Cantonese (zh-HK) + English (en-US) tactical voice announcements
 * cleanly back-to-back without overlapping until stopVoiceLoop() / stopAlertAudio() is called.
 */
export function startBilingualVoiceLoop(
  payload: Pick<IntrusionAlertPayload, 'voiceEn' | 'voiceYue'>,
  getLangMode: () => AlertLangMode
) {
  if (typeof window === 'undefined' || !('speechSynthesis' in window)) return
  stopVoiceLoop()
  const myToken = ++voiceLoopToken

  const speakSingle = (text: string, lang: string, prefixes: string[], rate: number): Promise<void> => {
    return new Promise((resolve) => {
      if (myToken !== voiceLoopToken) {
        resolve()
        return
      }
      try {
        const synth = window.speechSynthesis
        const voices = synth.getVoices?.() || []
        const utter = new SpeechSynthesisUtterance(text)
        utter.lang = lang
        utter.rate = rate
        utter.pitch = 1.0
        const voice = pickBestVoice(voices, prefixes)
        if (voice) utter.voice = voice

        let settled = false
        const done = () => {
          if (settled) return
          settled = true
          window.clearTimeout(fallbackTimer)
          resolve()
        }
        // Fallback guard in case a browser fails to emit onend
        const fallbackTimer = window.setTimeout(done, 11_000)
        utter.onend = done
        utter.onerror = done
        synth.speak(utter)
      } catch {
        resolve()
      }
    })
  }

  const sleepLoop = (ms: number): Promise<void> => {
    return new Promise((resolve) => {
      if (myToken !== voiceLoopToken) {
        resolve()
        return
      }
      voiceLoopTimer = window.setTimeout(() => {
        voiceLoopTimer = null
        resolve()
      }, ms)
    })
  }

  const runCycle = async () => {
    while (myToken === voiceLoopToken) {
      const mode = getLangMode()
      if (mode === 'both' || mode === 'yue') {
        await speakSingle(payload.voiceYue, 'zh-HK', ['zh-hk', 'yue', 'zh-tw', 'zh'], 1.06)
        if (myToken !== voiceLoopToken) break
        await sleepLoop(400)
      }
      if (mode === 'both' || mode === 'en') {
        await speakSingle(payload.voiceEn, 'en-US', ['en-us', 'en-gb', 'en'], 1.04)
        if (myToken !== voiceLoopToken) break
      }
      // Pause briefly between rounds so the sci-fi siren rings clearly before repeating
      await sleepLoop(1600)
    }
  }

  void runCycle()
}

export interface CantoneseBriefingInput {
  liveFeed: any[]
  activeBlocks: number
  activeVirtualPatches: number
  pendingApprovals: number
  trippedPatches: number
  totalThreats24h: number
  windowMinutes?: number
  nowMs?: number
}

export interface CantoneseBriefingResult {
  text: string
  recentCount: number
  recentBlocked: number
  recentBreaches: number
  topRegion: string
  topTarget: string
  topCategory: string
}

const COUNTRY_ZH_MAP: Record<string, string> = {
  'united states': '美國',
  'usa': '美國',
  'us': '美國',
  'china': '中國內地',
  'hong kong': '香港',
  'taiwan': '台灣',
  'macao': '澳門',
  'macau': '澳門',
  'singapore': '新加坡',
  'japan': '日本',
  'south korea': '韓國',
  'korea': '韓國',
  'republic of korea': '韓國',
  'germany': '德國',
  'united kingdom': '英國',
  'uk': '英國',
  'france': '法國',
  'netherlands': '荷蘭',
  'the netherlands': '荷蘭',
  'russia': '俄羅斯',
  'russian federation': '俄羅斯',
  'canada': '加拿大',
  'australia': '澳洲',
  'new zealand': '紐西蘭',
  'india': '印度',
  'brazil': '巴西',
  'vietnam': '越南',
  'thailand': '泰國',
  'malaysia': '馬來西亞',
  'indonesia': '印尼',
  'philippines': '菲律賓',
  'cambodia': '柬埔寨',
  'ireland': '愛爾蘭',
  'sweden': '瑞典',
  'finland': '芬蘭',
  'norway': '挪威',
  'denmark': '丹麥',
  'poland': '波蘭',
  'ukraine': '烏克蘭',
  'turkey': '土耳其',
  'türkiye': '土耳其',
  'italy': '意大利',
  'spain': '西班牙',
  'portugal': '葡萄牙',
  'switzerland': '瑞士',
  'belgium': '比利時',
  'austria': '奧地利',
  'czechia': '捷克',
  'czech republic': '捷克',
  'romania': '羅馬尼亞',
  'bulgaria': '保加利亞',
  'hungary': '匈牙利',
  'greece': '希臘',
  'lithuania': '立陶宛',
  'latvia': '拉脫維亞',
  'estonia': '愛沙尼亞',
  'mexico': '墨西哥',
  'argentina': '阿根廷',
  'colombia': '哥倫比亞',
  'chile': '智利',
  'south africa': '南非',
  'egypt': '埃及',
  'nigeria': '尼日利亞',
  'united arab emirates': '阿聯酋',
  'saudi arabia': '沙地阿拉伯',
  'israel': '以色列',
  'iran': '伊朗',
  'pakistan': '巴基斯坦',
  'bangladesh': '孟加拉',
  'panama': '巴拿馬',
  'seychelles': '塞舌爾',
  'luxembourg': '盧森堡'
}

const CITY_ZH_MAP: Record<string, string> = {
  'ashburn': '阿什本',
  'phoenix': '鳳凰城',
  'north charleston': '北查爾斯頓',
  'san jose': '聖荷西',
  'los angeles': '洛杉磯',
  'new york': '紐約',
  'seattle': '西雅圖',
  'dallas': '達拉斯',
  'chicago': '芝加哥',
  'miami': '邁阿密',
  'atlanta': '亞特蘭大',
  'san francisco': '三藩市',
  'santa clara': '聖克拉拉',
  'mountain view': '山景城',
  'boardman': '俄勒岡',
  'council bluffs': '愛荷華',
  'columbus': '哥倫布',
  'kansas city': '堪薩斯城',
  'frankfurt': '法蘭克福',
  'falkenstein': '法爾肯施泰因',
  'nuremberg': '紐倫堡',
  'berlin': '柏林',
  'munich': '慕尼黑',
  'amsterdam': '阿姆斯特丹',
  'london': '倫敦',
  'paris': '巴黎',
  'dublin': '都柏林',
  'stockholm': '斯德哥爾摩',
  'helsinki': '赫爾辛基',
  'warsaw': '華沙',
  'moscow': '莫斯科',
  'tokyo': '東京',
  'osaka': '大阪',
  'seoul': '首爾',
  'singapore': '新加坡',
  'hong kong': '香港',
  'taipei': '台北',
  'beijing': '北京',
  'shanghai': '上海',
  'shenzhen': '深圳',
  'guangzhou': '廣州',
  'hangzhou': '杭州',
  'mumbai': '孟買',
  'bengaluru': '班加羅爾',
  'sydney': '悉尼',
  'melbourne': '墨爾本',
  'toronto': '多倫多',
  'vancouver': '溫哥華',
  'montreal': '蒙特利爾',
  'sao paulo': '聖保羅',
  'são paulo': '聖保羅',
  'bangkok': '曼谷',
  'kuala lumpur': '吉隆坡',
  'jakarta': '雅加達',
  'manila': '馬尼拉',
  'hanoi': '河內',
  'ho chi minh city': '胡志明市',
  'dubai': '杜拜'
}

function translateGeoToChinese(rawGeo: string): string {
  const cleaned = String(rawGeo || '')
    .replace(/\s*\[(TEST|DRILL)\]/gi, '')
    .trim()
  if (!cleaned || /模擬|未知|unknown|local|內網|保留/i.test(cleaned)) return ''

  const parts = cleaned.split(',').map((p) => p.trim()).filter(Boolean)
  if (parts.length === 1) {
    const low = parts[0].toLowerCase()
    return COUNTRY_ZH_MAP[low] || CITY_ZH_MAP[low] || parts[0]
  }
  const cityRaw = parts[0]
  const countryRaw = parts[parts.length - 1]
  const countryZh = COUNTRY_ZH_MAP[countryRaw.toLowerCase()] || countryRaw
  const cityZh = CITY_ZH_MAP[cityRaw.toLowerCase()] || ''

  if (cityZh && cityZh !== countryZh) {
    return `${countryZh}${cityZh}`
  }
  return countryZh
}

const SITE_LOG_ALIAS: Record<string, string> = {
  aiecohk: 'aieco.hk 主站',
  aiecohk_uat: 'aieco.hk 測試站',
  good_price_nuxt: 'goods.aieco.hk',
  lifebuoy: 'lifebuoy.aieco.hk',
  ball_king: 'ball_king 站點',
  lightshield: 'Light Shield 防護後台',
  chukun: 'chukun 站點',
  brian: 'brian 站點',
  oak: 'oak 站點'
}

function extractTargetDomainAndArea(ev: any): string {
  const method = String(ev?.method || '').toUpperCase()
  const source = String(ev?.source || '').toLowerCase()
  const reqPath = String(ev?.path || '')
  const payload = String(ev?.payload || '')

  if (method === 'SSH' || source.includes('ssh') || reqPath.startsWith('/ssh')) {
    return '伺服器 SSH 登入端口'
  }

  let siteLabel = ''
  const fileMatch = payload.match(/\bfile=([^\s,;]+)/i)
  if (fileMatch?.[1]) {
    const rawSite = fileMatch[1]
      .replace(/\.error\.log$/i, '')
      .replace(/\.log$/i, '')
      .replace(/^node_/i, '')
      .trim()
    siteLabel = SITE_LOG_ALIAS[rawSite.toLowerCase()] || rawSite
  } else {
    const hostMatch = payload.match(/\bhost=([^\s,;]+)/i)
    if (hostMatch?.[1]) siteLabel = hostMatch[1].trim()
  }

  let areaLabel = ''
  const pLow = reqPath.toLowerCase()
  if (/\.env|\.git|\.htaccess|backup\.sql|\.sql\.gz|meta-data/.test(pLow)) {
    areaLabel = '機密設定檔位置'
  } else if (/wp-admin|wp-login|phpmyadmin|admin|aspnet_webadmin/.test(pLow)) {
    areaLabel = '管理後台入口'
  } else if (/\.php|phpunit|eval-stdin|_ignition|think/.test(pLow)) {
    areaLabel = 'PHP 系統路徑'
  } else if (/\/api\/|graphql/.test(pLow)) {
    areaLabel = 'API 接口位置'
  } else if (/login|auth|signin/.test(pLow)) {
    areaLabel = '登入驗證頁'
  } else if (/\/blog\/|\/products\//.test(pLow)) {
    areaLabel = '前台內容頁面'
  }

  if (siteLabel && areaLabel) return `${siteLabel} 嘅${areaLabel}`
  if (siteLabel) return `${siteLabel} 網站`
  if (areaLabel) return `網站${areaLabel}`
  return ''
}

function humanizeAttackCategory(rawCat: string): string {
  const c = String(rawCat || '').trim()
  if (!c || c === '一般流量') return ''
  const low = c.toLowerCase()
  if (/sql|mysql/.test(low)) return 'SQL 資料庫注入攻擊'
  if (/ssh|brute/.test(low)) return 'SSH 密碼暴力破解'
  if (/rce|php-cgi|phpunit|thinkphp|ignition|command/.test(low)) return '遠端程式碼執行探測'
  if (/traversal|機密|secret|\.env|路徑穿越/.test(low)) return '路徑穿越與機密竊取探測'
  if (/xss|script/.test(low)) return '跨站腳本注入探測'
  if (/prompt|提示注入|ai/.test(low)) return 'AI 提示注入攻擊'
  if (/middleware|bypass|驗證繞過/.test(low)) return '身分驗證繞過探測'
  if (/5d|高維/.test(low)) return '高維混淆異常掃描'
  if (/scan|探測|掃描|後台/.test(low)) return '自動化漏洞掃描'
  return c.replace(/\(.*?\)/g, '').trim()
}

/**
 * Build a natural Hong Kong Cantonese (zh-HK) spoken status summary
 * of the latest 5-minute attack posture with Chinese region names,
 * attacked domain/location, and humanized attack type.
 */
export function buildCantoneseStatusBriefing(input: CantoneseBriefingInput): CantoneseBriefingResult {
  const windowMinutes = Math.max(1, Number(input.windowMinutes || 5))
  const now = Number(input.nowMs || Date.now())
  const cutoff = now - windowMinutes * 60 * 1000
  const feed = Array.isArray(input.liveFeed) ? input.liveFeed : []

  const allThreats = feed.filter((ev) => ev && ev.hybridAction !== 'ALLOW')
  const recentThreats = allThreats.filter((ev) => {
    const ts = Date.parse(String(ev.timestamp || ''))
    return Number.isFinite(ts) && ts >= cutoff
  })

  const recentCount = recentThreats.length
  const recentBlocked = recentThreats.filter(
    (ev) => ev.hybridAction === 'AUTO_TEMP_BLOCK' || Boolean(ev.isBlocked)
  ).length
  const recentBreaches = recentThreats.filter((ev) => Boolean(ev.breachSuspected)).length

  const pickTopFrom = (list: any[]) => {
    const regionCounts = new Map<string, number>()
    const targetCounts = new Map<string, number>()
    const catCounts = new Map<string, number>()
    for (const ev of list) {
      const regionZh = translateGeoToChinese(ev.geoLabel || '')
      if (regionZh) regionCounts.set(regionZh, (regionCounts.get(regionZh) || 0) + 1)

      const target = extractTargetDomainAndArea(ev)
      if (target) targetCounts.set(target, (targetCounts.get(target) || 0) + 1)

      const cat = humanizeAttackCategory(ev.category || '')
      if (cat) catCounts.set(cat, (catCounts.get(cat) || 0) + 1)
    }
    return {
      topRegion: [...regionCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || '',
      topTarget: [...targetCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || '',
      topCategory: [...catCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || ''
    }
  }

  const activeSummary = pickTopFrom(recentCount > 0 ? recentThreats : allThreats.slice(0, 5))
  const { topRegion, topTarget, topCategory } = activeSummary

  const parts: string[] = [`光盾每${windowMinutes}分鐘廣東話安全簡報。`]

  if (recentCount === 0) {
    parts.push(`過去${windowMinutes}分鐘未有新增攻擊，系統平靜正常。`)
    if (allThreats.length > 0 && (topRegion || topTarget || topCategory)) {
      const latestBits: string[] = []
      if (topRegion) latestBits.push(`來自${topRegion}`)
      if (topTarget) latestBits.push(`針對${topTarget}`)
      if (topCategory) latestBits.push(`屬於${topCategory}`)
      parts.push(`對上一波紀錄${latestBits.join('，')}，已經妥善處理。`)
    }
  } else {
    const blockedPhrase =
      recentBlocked === recentCount
        ? '全部已經自動攔截。'
        : `其中 ${recentBlocked} 宗已經自動攔截。`
    parts.push(`過去${windowMinutes}分鐘，共偵測到 ${recentCount} 宗攻擊，${blockedPhrase}`)
    if (recentBreaches > 0) {
      parts.push(`高度注意！有 ${recentBreaches} 宗疑似成功入侵跡象，請即刻處理紅色警報！`)
    }
    const detailBits: string[] = []
    if (topRegion) detailBits.push(`主要來自${topRegion}`)
    if (topTarget) detailBits.push(`攻擊位置集中喺${topTarget}`)
    if (topCategory) detailBits.push(`類型係${topCategory}`)
    if (detailBits.length > 0) {
      parts.push(`${detailBits.join('，')}。`)
    }
  }

  const blocks = Number(input.activeBlocks || 0)
  const patches = Number(input.activeVirtualPatches || 0)
  const pending = Number(input.pendingApprovals || 0)
  const tripped = Number(input.trippedPatches || 0)

  parts.push(`目前全站封鎖緊 ${blocks} 個 IP，生效中虛擬補丁有 ${patches} 條。`)

  if (tripped > 0) {
    parts.push(`注意，誤殺熔斷安全閥已自動降級 ${tripped} 條補丁規則，請前往檢視。`)
  }
  if (pending > 0) {
    parts.push(`另外有 ${pending} 宗事件等待零號節點簽核。`)
  } else if (recentCount > 0 && recentBreaches === 0 && tripped === 0) {
    parts.push('整體防線穩固正常。')
  }

  return {
    text: parts.join(''),
    recentCount,
    recentBlocked,
    recentBreaches,
    topRegion,
    topTarget,
    topCategory
  }
}

let briefingDelayTimer: number | null = null

/**
 * Soft futuristic 2-note chime signalling a routine Cantonese status briefing
 * (intentionally calm and distinct from the urgent Red Alert siren).
 */
export function playBriefingChime() {
  const ctx = getAudioContext()
  if (!ctx) return
  const now = ctx.currentTime + 0.02
  const notes = [587.33, 880.0] // D5 -> A5 calm chime
  notes.forEach((freq, idx) => {
    const t0 = now + idx * 0.1
    const osc = ctx.createOscillator()
    const gain = ctx.createGain()
    osc.type = 'sine'
    osc.frequency.setValueAtTime(freq, t0)
    gain.gain.setValueAtTime(0.001, t0)
    gain.gain.linearRampToValueAtTime(0.08, t0 + 0.02)
    gain.gain.exponentialRampToValueAtTime(0.001, t0 + 0.32)
    osc.connect(gain).connect(ctx.destination)
    osc.start(t0)
    osc.stop(t0 + 0.34)
  })
}

export function stopCantoneseBriefing() {
  if (typeof window === 'undefined') return
  if (briefingDelayTimer !== null) {
    window.clearTimeout(briefingDelayTimer)
    briefingDelayTimer = null
  }
  try {
    if ('speechSynthesis' in window) {
      window.speechSynthesis.cancel()
    }
  } catch {
    // ignore
  }
}

/**
 * Speak a one-shot Hong Kong Cantonese (zh-HK) status briefing via browser SpeechSynthesis.
 */
export function speakCantoneseBriefing(text: string, onEnd?: () => void) {
  if (typeof window === 'undefined' || !('speechSynthesis' in window) || !text) {
    onEnd?.()
    return
  }
  stopCantoneseBriefing()
  playBriefingChime()

  briefingDelayTimer = window.setTimeout(() => {
    briefingDelayTimer = null
    try {
      const synth = window.speechSynthesis
      const voices = synth.getVoices?.() || []
      const utter = new SpeechSynthesisUtterance(text)
      utter.lang = 'zh-HK'
      utter.rate = 1.02
      utter.pitch = 1.0
      const voice = pickBestVoice(voices, ['zh-hk', 'yue', 'zh-tw', 'zh'])
      if (voice) utter.voice = voice

      let finished = false
      const done = () => {
        if (finished) return
        finished = true
        window.clearTimeout(guard)
        onEnd?.()
      }
      const guard = window.setTimeout(done, 25_000)
      utter.onend = done
      utter.onerror = done
      synth.speak(utter)
    } catch {
      onEnd?.()
    }
  }, 240)
}
