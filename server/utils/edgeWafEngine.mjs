import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

/**
 * Light Shield · Phase 5 Edge WAF Bidirectional Sync Engine
 * Supports:
 *   1. Tencent Cloud EdgeOne (TEO API 2022-09-01 via native TC3-HMAC-SHA256 signing)
 *      - DescribeSecurityIPGroup (connection test & count)
 *      - ModifySecurityIPGroup (Mode: 'append' on block, 'remove' on unblock)
 *   2. Cloudflare WAF IP Access Rules API v4
 *      - GET /zones/{zoneId} (connection test)
 *      - POST /zones/{zoneId}/firewall/access_rules/rules (mode: 'block')
 *      - DELETE /zones/{zoneId}/firewall/access_rules/rules/{ruleId} (unblock)
 *
 * Zero external SDK dependencies. Graceful degradation: Edge API failures NEVER block
 * or break local Nginx protection, and Node 0 allowlist/loopback IPs are NEVER pushed.
 */

const LOOPBACK_PROTECTED = new Set(['127.0.0.1', '::1', '0.0.0.0', '::'])

export function maskSecret(val) {
  const s = String(val || '').trim()
  if (!s) return ''
  if (s.length <= 8) return `${s.slice(0, 2)}****`
  return `${s.slice(0, 4)}****${s.slice(-4)}`
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex')
}

function hmacSha256(key, msg, encoding) {
  const h = crypto.createHmac('sha256', key).update(msg, 'utf8')
  return encoding ? h.digest(encoding) : h.digest()
}

/**
 * Official Tencent Cloud API v3 TC3-HMAC-SHA256 request signer (service: teo).
 */
export function signTencentCloudTc3Request({
  secretId,
  secretKey,
  host = 'teo.tencentcloudapi.com',
  service = 'teo',
  action,
  version = '2022-09-01',
  payloadJson,
  timestampSec = Math.floor(Date.now() / 1000)
}) {
  const cleanHost = String(host || 'teo.tencentcloudapi.com').replace(/^https?:\/\//i, '').replace(/\/.*$/, '')
  const ts = Math.floor(Number(timestampSec))
  const dateUtc = new Date(ts * 1000).toISOString().slice(0, 10)
  const contentType = 'application/json; charset=utf-8'

  const canonicalHeaders = `content-type:${contentType}\nhost:${cleanHost}\nx-tc-action:${String(action).toLowerCase()}\n`
  const signedHeaders = 'content-type;host;x-tc-action'
  const hashedPayload = sha256Hex(payloadJson)
  const canonicalRequest = `POST\n/\n\n${canonicalHeaders}\n${signedHeaders}\n${hashedPayload}`

  const credentialScope = `${dateUtc}/${service}/tc3_request`
  const stringToSign = `TC3-HMAC-SHA256\n${ts}\n${credentialScope}\n${sha256Hex(canonicalRequest)}`

  const secretDate = hmacSha256(`TC3${secretKey}`, dateUtc)
  const secretService = hmacSha256(secretDate, service)
  const secretSigning = hmacSha256(secretService, 'tc3_request')
  const signature = hmacSha256(secretSigning, stringToSign, 'hex')

  const authorization = `TC3-HMAC-SHA256 Credential=${secretId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`

  return {
    url: `https://${cleanHost}/`,
    headers: {
      Authorization: authorization,
      'Content-Type': contentType,
      Host: cleanHost,
      'X-TC-Action': action,
      'X-TC-Timestamp': String(ts),
      'X-TC-Version': version
    }
  }
}

async function fetchWithTimeout(fetcher, url, options = {}, timeoutMs = 8000) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    return await fetcher(url, { ...options, signal: controller.signal })
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Call Tencent Cloud EdgeOne (TEO 2022-09-01) API.
 */
async function callEdgeOneApi(eoCfg, action, bodyObj, fetcher = globalThis.fetch) {
  const payloadJson = JSON.stringify(bodyObj)
  const signed = signTencentCloudTc3Request({
    secretId: eoCfg.secretId,
    secretKey: eoCfg.secretKey,
    host: eoCfg.endpoint || 'teo.tencentcloudapi.com',
    service: 'teo',
    action,
    version: '2022-09-01',
    payloadJson
  })

  const resp = await fetchWithTimeout(
    fetcher,
    signed.url,
    {
      method: 'POST',
      headers: signed.headers,
      body: payloadJson
    },
    8500
  )

  const data = await resp.json().catch(() => ({}))
  const errObj = data?.Response?.Error
  if (!resp.ok || errObj) {
    const code = errObj?.Code || `HTTP_${resp.status}`
    const msg = errObj?.Message || `EdgeOne API 錯誤 (${resp.status})`
    return { ok: false, provider: 'edgeone', code, error: `${code}: ${msg}`, raw: data }
  }
  return { ok: true, provider: 'edgeone', data: data?.Response || {} }
}

export function extractIpsFromEdgeOneCondition(condition = '') {
  const m = String(condition || '').match(/in\s*\[([^\]]*)\]/i)
  if (!m) return []
  return m[1]
    .split(',')
    .map((s) => s.trim().replace(/^['"]|['"]$/g, ''))
    .filter(Boolean)
}

export function buildEdgeOneIpCondition(ips = []) {
  const clean = Array.from(new Set(ips.map((x) => String(x || '').trim()).filter(Boolean)))
  if (!clean.length) return ''
  return `\${http.request.ip} in [${clean.map((ip) => `'${ip}'`).join(', ')}]`
}

function buildEdgeOnePolicyEntityBody(eoCfg) {
  const entity = String(eoCfg?.entity || 'ZoneDefaultPolicy').trim()
  const host = String(eoCfg?.host || '').trim()
  if (entity === 'Host' && host) {
    return { ZoneId: String(eoCfg.zoneId).trim(), Entity: 'Host', Host: host }
  }
  return { ZoneId: String(eoCfg.zoneId).trim(), Entity: 'ZoneDefaultPolicy' }
}

export async function testEdgeOneConnection(eoCfg, fetcher = globalThis.fetch) {
  const syncMode = String(eoCfg?.syncMode || 'custom-rule')
  if (!eoCfg?.secretId || !eoCfg?.secretKey || !eoCfg?.zoneId) {
    return {
      ok: false,
      provider: 'edgeone',
      error: '尚未填寫完整的 EdgeOne SecretId / SecretKey / ZoneId。'
    }
  }

  // Free / Basic Plan Mode: Custom Rules via DescribeSecurityPolicy (NO IP Group & NO plan upgrade required!)
  if (syncMode === 'custom-rule') {
    const res = await callEdgeOneApi(
      eoCfg,
      'DescribeSecurityPolicy',
      buildEdgeOnePolicyEntityBody(eoCfg),
      fetcher
    )
    if (!res.ok) return res
    const rules = res.data?.SecurityPolicy?.CustomRules?.Rules || []
    const ruleName = String(eoCfg.ruleName || 'LightShield_AutoBlock').trim()
    const managed = rules.find((r) => String(r?.Name || '') === ruleName)
    const ips = managed ? extractIpsFromEdgeOneCondition(managed.Condition) : []
    return {
      ok: true,
      provider: 'edgeone',
      syncMode: 'custom-rule',
      zoneId: eoCfg.zoneId,
      ruleName,
      totalCustomRules: rules.length,
      edgeIpCount: ips.length,
      messageZh: `EdgeOne 免費／基礎版（自定義規則模式）連線成功！目前站點共有 ${rules.length} 條自定義規則，光盾封鎖規則「${ruleName}」內含 ${ips.length} 個邊緣 IP（無需升級 IP Group 方案）。`
    }
  }

  // Enterprise / Pro Plan Mode: Security IP Group
  if (!eoCfg?.groupId) {
    return {
      ok: false,
      provider: 'edgeone',
      error: 'IP 群組模式需填寫數字 GroupId（若為免費／基礎版請切換為「自定義規則模式」免升級）。'
    }
  }
  const res = await callEdgeOneApi(
    eoCfg,
    'DescribeSecurityIPGroup',
    {
      ZoneId: String(eoCfg.zoneId).trim(),
      GroupIds: [Number(eoCfg.groupId)]
    },
    fetcher
  )
  if (!res.ok) return res
  const groups = res.data?.IPGroups || []
  const matched = groups.find((g) => Number(g?.IPGroup?.GroupId ?? g?.GroupId) === Number(eoCfg.groupId)) || groups[0]
  const content = matched?.IPGroup?.Content || matched?.Content || []
  const groupName = matched?.IPGroup?.Name || matched?.Name || eoCfg.groupName || 'light-shield-blocklist'
  return {
    ok: true,
    provider: 'edgeone',
    syncMode: 'ip-group',
    zoneId: eoCfg.zoneId,
    groupId: Number(eoCfg.groupId),
    groupName,
    edgeIpCount: Array.isArray(content) ? content.length : 0,
    messageZh: `EdgeOne 連線成功！群組「${groupName}」（ID ${eoCfg.groupId}）目前共有 ${Array.isArray(content) ? content.length : 0} 筆邊緣 IP。`
  }
}

function stripNullDeep(obj) {
  if (Array.isArray(obj)) return obj.map(stripNullDeep).filter((v) => v !== undefined && v !== null)
  if (obj && typeof obj === 'object') {
    const out = {}
    for (const [k, v] of Object.entries(obj)) {
      if (v === null || v === undefined) continue
      const cleaned = stripNullDeep(v)
      if (cleaned !== undefined && cleaned !== null) out[k] = cleaned
    }
    return out
  }
  return obj
}

function sanitizeExistingCustomRule(rule) {
  const ruleType = rule?.RuleType || 'PreciseMatchRule'
  const clean = {
    ...(rule?.Id ? { Id: String(rule.Id) } : {}),
    Name: String(rule?.Name || 'CustomRule'),
    Condition: String(rule?.Condition || ''),
    Action: stripNullDeep(rule?.Action || { Name: 'Deny' }),
    Enabled: rule?.Enabled === 'off' ? 'off' : 'on',
    RuleType: ruleType
  }
  if (ruleType === 'PreciseMatchRule' && typeof rule?.Priority === 'number') {
    clean.Priority = rule.Priority
  }
  return clean
}

export async function edgeOneModifyIp(eoCfg, mode, ips, fetcher = globalThis.fetch) {
  const cleanIps = (Array.isArray(ips) ? ips : [ips]).map((x) => String(x || '').trim()).filter(Boolean)
  if (!cleanIps.length) return { ok: true, provider: 'edgeone', skipped: true }

  const syncMode = String(eoCfg?.syncMode || 'custom-rule')

  // Free / Basic Plan Mode: safely read-modify-write ONE dedicated CustomRule (`LightShield_AutoBlock`)
  // while keeping ALL user's other CustomRules 100% untouched!
  if (syncMode === 'custom-rule') {
    const entityBody = buildEdgeOnePolicyEntityBody(eoCfg)
    const descRes = await callEdgeOneApi(eoCfg, 'DescribeSecurityPolicy', entityBody, fetcher)
    if (!descRes.ok) return descRes

    const existingRules = Array.isArray(descRes.data?.SecurityPolicy?.CustomRules?.Rules)
      ? descRes.data.SecurityPolicy.CustomRules.Rules
      : []
    const ruleName = String(eoCfg.ruleName || 'LightShieldAutoBlock').trim()
    const safeRuleNameMatch = ruleName.replace(/[^a-zA-Z0-9-]/g, '') || 'LightShieldAutoBlock'
    const isOurRule = (r) => {
      const n = String(r?.Name || '')
      return n === ruleName || n === safeRuleNameMatch || n === 'LightShield_AutoBlock' || n === 'LightShieldAutoBlock'
    }
    const idx = existingRules.findIndex(isOurRule)
    const currentIps = idx >= 0 ? extractIpsFromEdgeOneCondition(existingRules[idx]?.Condition) : []

    let nextIps
    if (mode === 'append') {
      nextIps = Array.from(new Set([...currentIps, ...cleanIps])).slice(0, 50)
    } else {
      const removeSet = new Set(cleanIps)
      nextIps = currentIps.filter((ip) => !removeSet.has(ip))
    }

    // Preserve all user-editable existing rules (skip output-only ManagedAccessRule & strip null fields)
    const preservedRules = existingRules
      .filter((r) => !isOurRule(r) && String(r?.RuleType || '') !== 'ManagedAccessRule')
      .map(sanitizeExistingCustomRule)

    const prevRule = idx >= 0 ? existingRules[idx] : {}
    // Tencent Cloud EdgeOne CustomRule Name is safest with alphanumeric/hyphen only
    const safeRuleName = ruleName.replace(/[^a-zA-Z0-9-]/g, '') || 'LightShieldAutoBlock'
    const attempts = []

    if (nextIps.length > 0) {
      // Attempt 1: Official Tencent Terraform CI verified BasicAccessRule (`${http.request.ip} in [...]`, works on Free/Basic)
      attempts.push({
        label: 'BasicAccessRule',
        body: {
          ...entityBody,
          SecurityConfig: {},
          SecurityPolicy: {
            CustomRules: {
              Rules: [
                {
                  ...(prevRule?.Id && prevRule?.RuleType === 'BasicAccessRule' ? { Id: String(prevRule.Id) } : {}),
                  Name: safeRuleName,
                  Condition: buildEdgeOneIpCondition(nextIps),
                  Action: { Name: 'Deny' },
                  Enabled: 'on',
                  RuleType: 'BasicAccessRule'
                },
                ...preservedRules
              ]
            }
          }
        }
      })

      // Attempt 2: Official TEO PreciseMatchRule with Priority 50
      attempts.push({
        label: 'PreciseMatchRule',
        body: {
          ...entityBody,
          SecurityConfig: {},
          SecurityPolicy: {
            CustomRules: {
              Rules: [
                {
                  ...(prevRule?.Id && prevRule?.RuleType === 'PreciseMatchRule' ? { Id: String(prevRule.Id) } : {}),
                  Name: safeRuleName,
                  Condition: buildEdgeOneIpCondition(nextIps),
                  Action: { Name: 'Deny' },
                  Enabled: 'on',
                  RuleType: 'PreciseMatchRule',
                  Priority: Number(prevRule?.Priority || 50)
                },
                ...preservedRules
              ]
            }
          }
        }
      })

      // Attempt 3: BasicAccessRule with explicit DenyActionParameters (some TEO API builds require sub-object)
      attempts.push({
        label: 'BasicAccessRule+DenyParams',
        body: {
          ...entityBody,
          SecurityConfig: {},
          SecurityPolicy: {
            CustomRules: {
              Rules: [
                {
                  ...(prevRule?.Id && prevRule?.RuleType === 'BasicAccessRule' ? { Id: String(prevRule.Id) } : {}),
                  Name: safeRuleName,
                  Condition: buildEdgeOneIpCondition(nextIps),
                  Action: {
                    Name: 'Deny',
                    DenyActionParameters: {
                      BlockIp: 'off',
                      ReturnCustomPage: 'off',
                      Stall: 'off'
                    }
                  },
                  Enabled: 'on',
                  RuleType: 'BasicAccessRule'
                },
                ...preservedRules
              ]
            }
          }
        }
      })

      // Attempt 4: Minimal single-IP / quoted double-quote condition check (in case TEO rejects single quotes or >N IPs)
      attempts.push({
        label: 'BasicAccessRule+DoubleQuotes',
        body: {
          ...entityBody,
          SecurityConfig: {},
          SecurityPolicy: {
            CustomRules: {
              Rules: [
                {
                  Name: safeRuleName,
                  Condition: `\${http.request.ip} in [${nextIps.map((ip) => `"${ip}"`).join(', ')}]`,
                  Action: { Name: 'Deny' },
                  Enabled: 'on',
                  RuleType: 'BasicAccessRule'
                },
                ...preservedRules
              ]
            }
          }
        }
      })
    } else {
      // Removing the last blocked IP: delete our rule cleanly while keeping all user rules
      attempts.push({
        label: 'CustomRulesClear',
        body: {
          ...entityBody,
          SecurityConfig: {},
          SecurityPolicy: {
            CustomRules: {
              Rules: preservedRules
            }
          }
        }
      })
    }

    const attemptErrors = []
    for (const att of attempts) {
      const modRes = await callEdgeOneApi(eoCfg, 'ModifySecurityPolicy', att.body, fetcher)
      if (modRes.ok) {
        return {
          ok: true,
          provider: 'edgeone',
          syncMode: `custom-rule:${att.label}`,
          mode,
          count: cleanIps.length,
          totalEdgeIps: nextIps.length,
          messageZh:
            mode === 'append'
              ? `EdgeOne 規則「${safeRuleName}」（${att.label}）已新增邊緣封鎖 ${cleanIps.length} 個 IP（累計 ${nextIps.length} IP，免升級方案）`
              : `EdgeOne 規則「${safeRuleName}」（${att.label}）已移除解封 ${cleanIps.join(', ')}（剩餘 ${nextIps.length} IP）`
        }
      }
      const reqId = modRes.raw?.Response?.RequestId || ''
      attemptErrors.push(`${att.label}=>${modRes.error}${reqId ? ` (ReqId:${reqId})` : ''}`)
      if (!String(modRes.code || '').includes('InvalidParameter')) {
        return {
          ...modRes,
          error: `${modRes.error} [${att.label}, ips=${nextIps.join(',')}, entity=${entityBody.Entity}, existing=${preservedRules.length}]`
        }
      }
    }

    return {
      ok: false,
      provider: 'edgeone',
      error: `EdgeOne 全部格式驗證失敗 [entity=${entityBody.Entity}, ips=${nextIps.join(',')}, existing=${preservedRules.length}] :: ${attemptErrors.join(' | ')}`
    }
  }

  // Enterprise / Pro Plan Mode: Security IP Group
  const res = await callEdgeOneApi(
    eoCfg,
    'ModifySecurityIPGroup',
    {
      ZoneId: String(eoCfg.zoneId).trim(),
      Mode: mode, // 'append' or 'remove'
      IPGroup: {
        GroupId: Number(eoCfg.groupId),
        Name: String(eoCfg.groupName || 'light-shield-blocklist').trim(),
        Content: cleanIps
      }
    },
    fetcher
  )
  if (!res.ok) return res
  return {
    ok: true,
    provider: 'edgeone',
    syncMode: 'ip-group',
    mode,
    count: cleanIps.length,
    messageZh:
      mode === 'append'
        ? `EdgeOne 邊緣群組 (ID ${eoCfg.groupId}) 已新增封鎖 ${cleanIps.join(', ')}`
        : `EdgeOne 邊緣群組 (ID ${eoCfg.groupId}) 已移除解封 ${cleanIps.join(', ')}`
  }
}

/**
 * Cloudflare WAF IP Access Rules API v4
 */
export async function testCloudflareConnection(cfCfg, fetcher = globalThis.fetch) {
  if (!cfCfg?.apiToken || !cfCfg?.zoneId) {
    return {
      ok: false,
      provider: 'cloudflare',
      error: '尚未填寫完整的 Cloudflare API Token 與 Zone ID。'
    }
  }
  const zoneId = String(cfCfg.zoneId).trim()
  const headers = {
    Authorization: `Bearer ${String(cfCfg.apiToken).trim()}`,
    'Content-Type': 'application/json'
  }
  const zoneResp = await fetchWithTimeout(
    fetcher,
    `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}`,
    { method: 'GET', headers },
    8000
  )
  const zoneData = await zoneResp.json().catch(() => ({}))
  if (!zoneResp.ok || !zoneData?.success) {
    const errMsg = zoneData?.errors?.[0]?.message || `HTTP ${zoneResp.status}`
    return { ok: false, provider: 'cloudflare', error: `Cloudflare 驗證失敗：${errMsg}` }
  }

  let ruleCount = 0
  try {
    const rulesResp = await fetchWithTimeout(
      fetcher,
      `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules?mode=block&per_page=50`,
      { method: 'GET', headers },
      8000
    )
    const rulesData = await rulesResp.json().catch(() => ({}))
    ruleCount = Number(rulesData?.result_info?.total_count ?? rulesData?.result?.length ?? 0)
  } catch {
    // non-fatal
  }

  const zoneName = zoneData?.result?.name || zoneId
  return {
    ok: true,
    provider: 'cloudflare',
    zoneId,
    zoneName,
    edgeIpCount: ruleCount,
    messageZh: `Cloudflare 連線成功！站點「${zoneName}」目前共有 ${ruleCount} 條邊緣封鎖規則。`
  }
}

export async function cloudflareBlockIp(cfCfg, ip, reasonZh = '', fetcher = globalThis.fetch) {
  const zoneId = String(cfCfg.zoneId).trim()
  const target = String(ip).includes(':') ? 'ip6' : 'ip'
  const resp = await fetchWithTimeout(
    fetcher,
    `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${String(cfCfg.apiToken).trim()}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        mode: 'block',
        configuration: { target, value: String(ip).trim() },
        notes: `Light Shield: ${String(reasonZh || 'Node 0 Edge Block').slice(0, 120)}`
      })
    },
    8000
  )
  const data = await resp.json().catch(() => ({}))
  // Cloudflare error code 10009 means "duplicate_of_existing" — treat as already blocked!
  const dup = Array.isArray(data?.errors) && data.errors.some((e) => Number(e?.code) === 10009)
  if (!resp.ok && !dup) {
    const errMsg = data?.errors?.[0]?.message || `HTTP ${resp.status}`
    return { ok: false, provider: 'cloudflare', error: `Cloudflare 封鎖失敗：${errMsg}` }
  }
  return {
    ok: true,
    provider: 'cloudflare',
    ruleId: data?.result?.id || '',
    duplicate: dup,
    messageZh: dup
      ? `Cloudflare 邊緣已存在 ${ip} 的封鎖規則`
      : `Cloudflare 邊緣已封鎖 ${ip}（Rule ID: ${data?.result?.id || 'ok'}）`
  }
}

export async function cloudflareUnblockIp(cfCfg, ip, knownRuleId = '', fetcher = globalThis.fetch) {
  const zoneId = String(cfCfg.zoneId).trim()
  const headers = {
    Authorization: `Bearer ${String(cfCfg.apiToken).trim()}`,
    'Content-Type': 'application/json'
  }
  let ruleId = String(knownRuleId || '').trim()

  if (!ruleId) {
    const lookupResp = await fetchWithTimeout(
      fetcher,
      `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules?configuration.value=${encodeURIComponent(ip)}&mode=block`,
      { method: 'GET', headers },
      8000
    )
    const lookupData = await lookupResp.json().catch(() => ({}))
    ruleId = lookupData?.result?.[0]?.id || ''
  }

  if (!ruleId) {
    return {
      ok: true,
      provider: 'cloudflare',
      notFound: true,
      messageZh: `Cloudflare 邊緣查無 ${ip} 的封鎖規則（已為放行狀態）`
    }
  }

  const delResp = await fetchWithTimeout(
    fetcher,
    `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/firewall/access_rules/rules/${encodeURIComponent(ruleId)}`,
    { method: 'DELETE', headers },
    8000
  )
  const delData = await delResp.json().catch(() => ({}))
  if (!delResp.ok || !delData?.success) {
    const errMsg = delData?.errors?.[0]?.message || `HTTP ${delResp.status}`
    return { ok: false, provider: 'cloudflare', error: `Cloudflare 解封失敗：${errMsg}` }
  }

  return {
    ok: true,
    provider: 'cloudflare',
    ruleId,
    messageZh: `Cloudflare 邊緣已解除封鎖 ${ip}（刪除 Rule ${ruleId}）`
  }
}

/**
 * Persistent local store for Web-UI-saved Edge WAF credentials (mode 0600, gitignored `data/`)
 * and IP-to-RuleId mapping + recent sync audit entries.
 */
export class EdgeWafStore {
  constructor(dataDir) {
    this.dataDir = dataDir || path.resolve(process.cwd(), 'data')
    this.configFile = path.join(this.dataDir, 'edge-waf-config.json')
    this.stateFile = path.join(this.dataDir, 'edge-waf-state.json')
  }

  readStoredConfig() {
    try {
      if (fs.existsSync(this.configFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.configFile, 'utf8'))
        if (parsed && typeof parsed === 'object') return parsed
      }
    } catch {
      // ignore corrupt file
    }
    return {}
  }

  saveStoredConfig(partial) {
    const prev = this.readStoredConfig()
    const next = {
      autoSyncOnBlock:
        partial.autoSyncOnBlock !== undefined
          ? Boolean(partial.autoSyncOnBlock)
          : prev.autoSyncOnBlock !== undefined
            ? Boolean(prev.autoSyncOnBlock)
            : true,
      edgeone: {
        enabled:
          partial.edgeone?.enabled !== undefined
            ? Boolean(partial.edgeone.enabled)
            : Boolean(prev.edgeone?.enabled),
        syncMode: String(partial.edgeone?.syncMode || prev.edgeone?.syncMode || 'custom-rule').trim(),
        endpoint: String(partial.edgeone?.endpoint || prev.edgeone?.endpoint || 'teo.intl.tencentcloudapi.com').trim(),
        zoneId: String(partial.edgeone?.zoneId ?? prev.edgeone?.zoneId ?? '').trim(),
        entity: String(partial.edgeone?.entity || prev.edgeone?.entity || 'ZoneDefaultPolicy').trim(),
        host: String(partial.edgeone?.host ?? prev.edgeone?.host ?? '').trim(),
        ruleName: String(partial.edgeone?.ruleName || prev.edgeone?.ruleName || 'LightShield_AutoBlock').trim(),
        groupId: String(partial.edgeone?.groupId ?? prev.edgeone?.groupId ?? '').trim(),
        groupName: String(partial.edgeone?.groupName || prev.edgeone?.groupName || 'light-shield-blocklist').trim(),
        // Blank secret input preserves existing saved secret (unless explicit clear)
        secretId: partial.edgeone?.clearSecrets
          ? ''
          : String(partial.edgeone?.secretId || '').trim() || String(prev.edgeone?.secretId || ''),
        secretKey: partial.edgeone?.clearSecrets
          ? ''
          : String(partial.edgeone?.secretKey || '').trim() || String(prev.edgeone?.secretKey || '')
      },
      cloudflare: {
        enabled:
          partial.cloudflare?.enabled !== undefined
            ? Boolean(partial.cloudflare.enabled)
            : Boolean(prev.cloudflare?.enabled),
        zoneId: String(partial.cloudflare?.zoneId ?? prev.cloudflare?.zoneId ?? '').trim(),
        apiToken: partial.cloudflare?.clearSecrets
          ? ''
          : String(partial.cloudflare?.apiToken || '').trim() || String(prev.cloudflare?.apiToken || '')
      },
      updatedAt: new Date().toISOString()
    }
    fs.mkdirSync(this.dataDir, { recursive: true })
    fs.writeFileSync(this.configFile, JSON.stringify(next, null, 2), { encoding: 'utf8', mode: 0o600 })
    return next
  }

  resolveEffectiveConfig(envCfg = {}) {
    const stored = this.readStoredConfig()
    const eoSecretId = stored.edgeone?.secretId || envCfg.edgeoneSecretId || ''
    const eoSecretKey = stored.edgeone?.secretKey || envCfg.edgeoneSecretKey || ''
    const eoZoneId = stored.edgeone?.zoneId || envCfg.edgeoneZoneId || ''
    const eoSyncMode = stored.edgeone?.syncMode || (envCfg.edgeoneIpGroupId ? 'ip-group' : 'custom-rule')
    const eoEntity = stored.edgeone?.entity || 'ZoneDefaultPolicy'
    const eoHost = stored.edgeone?.host || ''
    const eoRuleName = stored.edgeone?.ruleName || 'LightShield_AutoBlock'
    const eoGroupId = stored.edgeone?.groupId || envCfg.edgeoneIpGroupId || ''
    const eoGroupName = stored.edgeone?.groupName || envCfg.edgeoneIpGroupName || 'light-shield-blocklist'
    const eoEndpoint = stored.edgeone?.endpoint || envCfg.edgeoneEndpoint || 'teo.intl.tencentcloudapi.com'
    const eoReady =
      eoSyncMode === 'ip-group'
        ? Boolean(eoSecretId && eoSecretKey && eoZoneId && eoGroupId)
        : Boolean(eoSecretId && eoSecretKey && eoZoneId)
    const eoEnabled = stored.edgeone?.enabled !== undefined ? Boolean(stored.edgeone.enabled) : eoReady

    const cfApiToken = stored.cloudflare?.apiToken || envCfg.cfApiToken || ''
    const cfZoneId = stored.cloudflare?.zoneId || envCfg.cfZoneId || ''
    const cfReady = Boolean(cfApiToken && cfZoneId)
    const cfEnabled = stored.cloudflare?.enabled !== undefined ? Boolean(stored.cloudflare.enabled) : cfReady

    const autoSyncOnBlock =
      stored.autoSyncOnBlock !== undefined
        ? Boolean(stored.autoSyncOnBlock)
        : envCfg.edgeSyncAutoOnBlock !== undefined
          ? Boolean(envCfg.edgeSyncAutoOnBlock)
          : true

    return {
      autoSyncOnBlock,
      edgeone: {
        enabled: eoEnabled,
        configured: eoReady,
        syncMode: eoSyncMode,
        endpoint: eoEndpoint,
        zoneId: eoZoneId,
        entity: eoEntity,
        host: eoHost,
        ruleName: eoRuleName,
        groupId: eoGroupId,
        groupName: eoGroupName,
        secretId: eoSecretId,
        secretKey: eoSecretKey
      },
      cloudflare: {
        enabled: cfEnabled,
        configured: cfReady,
        zoneId: cfZoneId,
        apiToken: cfApiToken
      },
      updatedAt: stored.updatedAt || null
    }
  }

  getSafePublicConfig(envCfg = {}) {
    const eff = this.resolveEffectiveConfig(envCfg)
    return {
      autoSyncOnBlock: eff.autoSyncOnBlock,
      updatedAt: eff.updatedAt,
      edgeone: {
        enabled: eff.edgeone.enabled,
        configured: eff.edgeone.configured,
        syncMode: eff.edgeone.syncMode,
        endpoint: eff.edgeone.endpoint,
        zoneId: eff.edgeone.zoneId,
        entity: eff.edgeone.entity,
        host: eff.edgeone.host,
        ruleName: eff.edgeone.ruleName,
        groupId: eff.edgeone.groupId,
        groupName: eff.edgeone.groupName,
        secretIdMasked: maskSecret(eff.edgeone.secretId),
        hasSecretKey: Boolean(eff.edgeone.secretKey)
      },
      cloudflare: {
        enabled: eff.cloudflare.enabled,
        configured: eff.cloudflare.configured,
        zoneId: eff.cloudflare.zoneId,
        apiTokenMasked: maskSecret(eff.cloudflare.apiToken),
        hasApiToken: Boolean(eff.cloudflare.apiToken)
      }
    }
  }

  readState() {
    try {
      if (fs.existsSync(this.stateFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.stateFile, 'utf8'))
        if (parsed && typeof parsed === 'object') {
          return {
            cfRuleIds: parsed.cfRuleIds || {},
            syncedIps: parsed.syncedIps || {},
            logs: Array.isArray(parsed.logs) ? parsed.logs : []
          }
        }
      }
    } catch {
      // ignore
    }
    return { cfRuleIds: {}, syncedIps: {}, logs: [] }
  }

  writeState(st) {
    try {
      fs.mkdirSync(this.dataDir, { recursive: true })
      fs.writeFileSync(this.stateFile, JSON.stringify(st, null, 2), 'utf8')
    } catch {
      // non-fatal
    }
  }

  recordSyncLog(entry) {
    const st = this.readState()
    st.logs.unshift({
      timestamp: new Date().toISOString(),
      ...entry
    })
    st.logs = st.logs.slice(0, 40)
    this.writeState(st)
    return st
  }
}

/**
 * Push a blocked IP to all enabled & configured Edge WAF providers (graceful fallback on error).
 */
export async function syncBlockIpToEdges({
  ip,
  reasonZh = '',
  allowlist = [],
  envCfg = {},
  edgeStore,
  force = false,
  fetcher = globalThis.fetch
}) {
  const cleanIp = String(ip || '').trim()
  if (!cleanIp || LOOPBACK_PROTECTED.has(cleanIp) || allowlist.includes(cleanIp)) {
    return {
      attempted: false,
      blockedByAllowlistGuard: true,
      results: []
    }
  }

  const eff = edgeStore.resolveEffectiveConfig(envCfg)
  if (!force && !eff.autoSyncOnBlock) {
    return { attempted: false, skippedReason: 'autoSyncDisabled', results: [] }
  }

  const tasks = []
  if (eff.edgeone.enabled && eff.edgeone.configured) {
    tasks.push(
      edgeOneModifyIp(eff.edgeone, 'append', [cleanIp], fetcher).catch((err) => ({
        ok: false,
        provider: 'edgeone',
        error: err?.message || 'EdgeOne 網路連線失敗'
      }))
    )
  }
  if (eff.cloudflare.enabled && eff.cloudflare.configured) {
    tasks.push(
      cloudflareBlockIp(eff.cloudflare, cleanIp, reasonZh, fetcher).catch((err) => ({
        ok: false,
        provider: 'cloudflare',
        error: err?.message || 'Cloudflare 網路連線失敗'
      }))
    )
  }

  if (tasks.length === 0) {
    return { attempted: false, skippedReason: 'noActiveProvider', results: [] }
  }

  const results = await Promise.all(tasks)
  const st = edgeStore.readState()
  for (const r of results) {
    if (r.ok) {
      if (r.provider === 'cloudflare' && r.ruleId) {
        st.cfRuleIds[cleanIp] = r.ruleId
      }
      st.syncedIps[cleanIp] = {
        ...(st.syncedIps[cleanIp] || {}),
        [r.provider]: new Date().toISOString()
      }
    }
    st.logs.unshift({
      timestamp: new Date().toISOString(),
      action: 'BLOCK',
      ip: cleanIp,
      provider: r.provider,
      ok: Boolean(r.ok),
      message: r.ok ? r.messageZh : r.error
    })
  }
  st.logs = st.logs.slice(0, 40)
  edgeStore.writeState(st)

  return { attempted: true, results }
}

/**
 * Remove an unblocked IP from all enabled & configured Edge WAF providers.
 */
export async function syncUnblockIpFromEdges({
  ip,
  envCfg = {},
  edgeStore,
  force = false,
  fetcher = globalThis.fetch
}) {
  const cleanIp = String(ip || '').trim()
  if (!cleanIp) return { attempted: false, results: [] }

  const eff = edgeStore.resolveEffectiveConfig(envCfg)
  if (!force && !eff.autoSyncOnBlock) {
    return { attempted: false, skippedReason: 'autoSyncDisabled', results: [] }
  }

  const stBefore = edgeStore.readState()
  const knownCfRuleId = stBefore.cfRuleIds?.[cleanIp] || ''

  const tasks = []
  if (eff.edgeone.enabled && eff.edgeone.configured) {
    tasks.push(
      edgeOneModifyIp(eff.edgeone, 'remove', [cleanIp], fetcher).catch((err) => ({
        ok: false,
        provider: 'edgeone',
        error: err?.message || 'EdgeOne 解封連線失敗'
      }))
    )
  }
  if (eff.cloudflare.enabled && eff.cloudflare.configured) {
    tasks.push(
      cloudflareUnblockIp(eff.cloudflare, cleanIp, knownCfRuleId, fetcher).catch((err) => ({
        ok: false,
        provider: 'cloudflare',
        error: err?.message || 'Cloudflare 解封連線失敗'
      }))
    )
  }

  if (tasks.length === 0) {
    return { attempted: false, skippedReason: 'noActiveProvider', results: [] }
  }

  const results = await Promise.all(tasks)
  const st = edgeStore.readState()
  for (const r of results) {
    if (r.ok) {
      if (r.provider === 'cloudflare') delete st.cfRuleIds[cleanIp]
      if (st.syncedIps[cleanIp]) {
        delete st.syncedIps[cleanIp][r.provider]
        if (Object.keys(st.syncedIps[cleanIp]).length === 0) {
          delete st.syncedIps[cleanIp]
        }
      }
    }
    st.logs.unshift({
      timestamp: new Date().toISOString(),
      action: 'UNBLOCK',
      ip: cleanIp,
      provider: r.provider,
      ok: Boolean(r.ok),
      message: r.ok ? r.messageZh : r.error
    })
  }
  st.logs = st.logs.slice(0, 40)
  edgeStore.writeState(st)

  return { attempted: true, results }
}
