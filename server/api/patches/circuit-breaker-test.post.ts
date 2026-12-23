import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { CircuitBreakerTracker } from '../../utils/circuitBreakerEngine.mjs'
import { getShieldConfig } from '../../utils/runtimeConfig'
import {
  compileVirtualPatchNginx,
  evaluateVirtualPatchesOnRequest,
  syncNginxVirtualPatchesFile
} from '../../utils/virtualPatchEngine.mjs'

/**
 * Phase 3 Acceptance Dry-Run Verifier (`POST /api/patches/circuit-breaker-test`)
 * Runs inside an isolated ephemeral sandbox (temporary directory + isolated CircuitBreakerTracker)
 * so real production virtual patches and Nginx files are NEVER touched.
 */
export default defineEventHandler(async (event) => {
  const config = getShieldConfig(event)
  const maxDistinctIps = config.cbMaxDistinctIps || 25
  const totalSimulatedIps = Math.max(30, maxDistinctIps + 5)

  const cb = new CircuitBreakerTracker({
    maxDistinctIps,
    maxTrafficRatio: config.cbMaxTrafficRatio || 0.4,
    watchHours: config.cbWatchHours || 24
  })

  // Simulated overly-broad newly approved rule that accidentally matches normal `/products/...` traffic
  const overbroadSpec = {
    ruleKey: 'vp-sim-overbroad-rule',
    cveId: 'SIM-OVERBROAD-TEST',
    ecosystem: 'NGINX',
    title: '模擬過寬誤殺規則（誤攔 /products/ 正常頁面）',
    severity: 'HIGH',
    matchTarget: 'URI',
    headerName: '',
    matchRegex: '/products/',
    status: 'ACTIVE',
    approvedAt: new Date().toISOString()
  }
  const compiled = compileVirtualPatchNginx(overbroadSpec)
  const sandboxRules: any[] = [{ ...overbroadSpec, nginxSnippet: compiled.ok ? compiled.nginxSnippet : '' }]

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'light-shield-cb-sim-'))
  try {
    const syncBefore = syncNginxVirtualPatchesFile(sandboxRules, tmpDir)
    let trippedAtIp = null
    let tripReasonZh = ''
    let blockedCountBeforeTrip = 0
    let passedAfterTrip = 0
    const baseNow = Date.now()

    for (let i = 1; i <= totalSimulatedIps; i++) {
      const ip = `203.0.113.${i}`
      const nowMs = baseNow + i * 2000
      cb.recordTrafficSample(nowMs)

      const evalRes = evaluateVirtualPatchesOnRequest(
        { uri: `/products/item-${i}`, userAgent: 'Mozilla/5.0 Chrome/131.0' },
        sandboxRules
      )

      if (evalRes.blocked) {
        blockedCountBeforeTrip++
        const hitRes = cb.recordRuleHit({
          ruleKey: overbroadSpec.ruleKey,
          cveId: overbroadSpec.cveId,
          ip,
          approvedAt: overbroadSpec.approvedAt,
          nowMs
        })
        if (hitRes.shouldTrip) {
          sandboxRules[0].status = 'TRIPPED'
          trippedAtIp = i
          tripReasonZh = hitRes.tripReasonZh
        }
      } else {
        passedAfterTrip++
      }
    }

    const syncAfter = syncNginxVirtualPatchesFile(sandboxRules, tmpDir)
    const finalVisitorCheck = evaluateVirtualPatchesOnRequest(
      { uri: '/products/tea-01', userAgent: 'Mozilla/5.0 Chrome/131.0' },
      sandboxRules
    )

    const passedExpectation =
      trippedAtIp !== null &&
      trippedAtIp <= maxDistinctIps + 1 &&
      sandboxRules[0].status === 'TRIPPED' &&
      syncAfter.activeCount === 0 &&
      finalVisitorCheck.httpStatus === 200 &&
      passedAfterTrip > 0

    return {
      ok: true,
      passedExpectation,
      totalSimulatedIps,
      thresholdMaxDistinctIps: maxDistinctIps,
      trippedAtIp,
      ruleStatusAfterTrip: sandboxRules[0].status,
      nginxActiveBeforeTrip: syncBefore.activeCount,
      nginxActiveAfterTrip: syncAfter.activeCount,
      blockedCountBeforeTrip,
      passedAfterTrip,
      finalNormalVisitorStatus: finalVisitorCheck.httpStatus,
      tripReasonZh
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})
