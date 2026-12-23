import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  EdgeWafStore,
  syncBlockIpToEdges,
  syncUnblockIpFromEdges,
  testCloudflareConnection,
  testEdgeOneConnection
} from '../../utils/edgeWafEngine.mjs'
import { getEdgeWafStore } from '../../utils/getStore'
import { getShieldConfig } from '../../utils/runtimeConfig'

export default defineEventHandler(async (event) => {
  const body = (await readBody(event).catch(() => ({}))) || {}
  const mode = String(body?.mode || 'live').toLowerCase()
  const provider = String(body?.provider || 'all').toLowerCase()
  const config = getShieldConfig(event)

  // Isolated sandbox verifier (no real API keys required, zero production side effects)
  if (mode === 'dry-run') {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'light-shield-edge-sim-'))
    try {
      const simStore = new EdgeWafStore(tmpDir)
      simStore.saveStoredConfig({
        autoSyncOnBlock: true,
        edgeone: {
          enabled: true,
          syncMode: 'custom-rule',
          endpoint: 'teo.intl.tencentcloudapi.com',
          zoneId: 'zone-sim-demo',
          entity: 'ZoneDefaultPolicy',
          ruleName: 'LightShield_AutoBlock',
          secretId: 'AKID_SIM_DEMO',
          secretKey: 'SIM_SECRET_KEY_DEMO'
        },
        cloudflare: {
          enabled: true,
          zoneId: 'cf-zone-sim-demo',
          apiToken: 'cf-token-sim-demo'
        }
      })

      const edgeBlockedSet = new Set<string>()
      let simCustomRules: any[] = [
        { Name: 'UserExistingRule', Enabled: 'on', Condition: "${http.request.uri.path} eq '/secret'", Action: { Name: 'Deny' } }
      ]
      const calls: string[] = []
      const mockFetcher = async (url: string, init: any) => {
        const u = String(url)
        const headers = init?.headers || {}
        const reqBody = init?.body ? JSON.parse(String(init.body)) : {}
        if (u.includes('tencentcloudapi.com')) {
          const action = headers['X-TC-Action']
          const hasTc3 = String(headers.Authorization || '').startsWith('TC3-HMAC-SHA256 ')
          calls.push(`EdgeOne:${action}:TC3=${hasTc3}`)
          if (action === 'DescribeSecurityPolicy') {
            return {
              ok: true,
              status: 200,
              json: async () => ({ Response: { SecurityPolicy: { CustomRules: { Rules: simCustomRules } } } })
            }
          }
          if (action === 'ModifySecurityPolicy') {
            simCustomRules = reqBody?.SecurityPolicy?.CustomRules?.Rules || []
            edgeBlockedSet.forEach((v) => {
              if (!v.startsWith('cf:')) edgeBlockedSet.delete(v)
            })
            const managed = simCustomRules.find((r: any) => r.Name === 'LightShieldAutoBlock' || r.Name === 'LightShield_AutoBlock')
            const m = String(managed?.Condition || '').match(/in\s*\[([^\]]*)\]/i)
            if (m) {
              for (const ip of m[1].split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean)) {
                edgeBlockedSet.add(ip)
              }
            }
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({ Response: { RequestId: 'sim-eo-req' } })
          }
        }
        if (u.includes('api.cloudflare.com')) {
          if (init?.method === 'POST') {
            const ip = reqBody?.configuration?.value
            if (ip) edgeBlockedSet.add(`cf:${ip}`)
            calls.push(`Cloudflare:POST:${ip}`)
            return {
              ok: true,
              status: 200,
              json: async () => ({ success: true, result: { id: 'cf-rule-sim-99' } })
            }
          }
          if (init?.method === 'DELETE') {
            edgeBlockedSet.delete('cf:203.0.113.77')
            calls.push('Cloudflare:DELETE:cf-rule-sim-99')
            return {
              ok: true,
              status: 200,
              json: async () => ({ success: true, result: { id: 'cf-rule-sim-99' } })
            }
          }
        }
        return { ok: false, status: 404, json: async () => ({}) }
      }

      const testIp = '203.0.113.77'
      const blockRes = await syncBlockIpToEdges({
        ip: testIp,
        reasonZh: 'Phase 5 沙盒邊緣同步測試',
        allowlist: ['127.0.0.1', '223.19.144.251'],
        edgeStore: simStore,
        fetcher: mockFetcher as any
      })
      const statusWhileBlocked = edgeBlockedSet.has(testIp) && edgeBlockedSet.has(`cf:${testIp}`) ? 403 : 200

      const unblockRes = await syncUnblockIpFromEdges({
        ip: testIp,
        edgeStore: simStore,
        fetcher: mockFetcher as any
      })
      const statusAfterUnblock = !edgeBlockedSet.has(testIp) && !edgeBlockedSet.has(`cf:${testIp}`) ? 200 : 403

      const allowlistGuardRes = await syncBlockIpToEdges({
        ip: '223.19.144.251',
        allowlist: ['127.0.0.1', '223.19.144.251'],
        edgeStore: simStore,
        fetcher: mockFetcher as any
      })

      const passedExpectation =
        blockRes.attempted &&
        blockRes.results.every((r: any) => r.ok) &&
        statusWhileBlocked === 403 &&
        unblockRes.attempted &&
        unblockRes.results.every((r: any) => r.ok) &&
        statusAfterUnblock === 200 &&
        Boolean(allowlistGuardRes.blockedByAllowlistGuard)

      return {
        ok: true,
        mode: 'dry-run',
        passedExpectation,
        testIp,
        statusWhileBlocked,
        statusAfterUnblock,
        allowlistProtected: Boolean(allowlistGuardRes.blockedByAllowlistGuard),
        apiTrace: calls
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  }

  // Live connectivity check against real EdgeOne and/or Cloudflare APIs
  const edgeStore = getEdgeWafStore()
  const eff = edgeStore.resolveEffectiveConfig(config)
  const results: any[] = []

  if (provider === 'all' || provider === 'edgeone') {
    if (eff.edgeone.configured) {
      results.push(await testEdgeOneConnection(eff.edgeone))
    } else if (provider === 'edgeone') {
      const missing: string[] = []
      if (!eff.edgeone.zoneId) missing.push('Zone ID')
      if (!eff.edgeone.secretId) missing.push('SecretId')
      if (!eff.edgeone.secretKey) missing.push('SecretKey')
      if (eff.edgeone.syncMode === 'ip-group' && !eff.edgeone.groupId) missing.push('Group ID')
      results.push({
        ok: false,
        provider: 'edgeone',
        error: `尚未填寫完整的 EdgeOne 設定（缺少：${missing.join('、') || '必要欄位'}；免費／基礎版無需 Group ID）。`
      })
    }
  }

  if (provider === 'all' || provider === 'cloudflare') {
    if (eff.cloudflare.configured) {
      results.push(await testCloudflareConnection(eff.cloudflare))
    } else if (provider === 'cloudflare') {
      results.push({
        ok: false,
        provider: 'cloudflare',
        error: '尚未填寫完整的 Cloudflare API Token 與 Zone ID。'
      })
    }
  }

  if (results.length === 0) {
    return {
      ok: false,
      mode: 'live',
      results: [],
      error: '尚未設定任何 EdgeOne 或 Cloudflare 連線資訊；請先填寫上方設定並儲存，或點「沙盒驗收模擬」。'
    }
  }

  return {
    ok: results.every((r) => r.ok),
    mode: 'live',
    results
  }
})
