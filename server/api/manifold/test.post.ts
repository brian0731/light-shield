import { ManifoldBehaviorTracker, evaluateManifold5D } from '../../utils/manifold5dEngine.mjs'

/**
 * Phase 2 Interactive Dry-Run Endpoint (`POST /api/manifold/test`)
 * Runs strictly inside an isolated ephemeral ManifoldBehaviorTracker so testing
 * NEVER modifies production blocks, state.json, or MySQL records.
 */
export default defineEventHandler(async (event) => {
  const body = (await readBody(event).catch(() => ({}))) || {}
  const preset = String(body?.preset || 'custom').toLowerCase()
  const tracker = new ManifoldBehaviorTracker()
  const baseNow = Date.now()

  if (preset === 'stealth-attack') {
    // Acceptance Criterion #1: Zero static SQLi/RCE keywords — uses double-encoding + multi-ecosystem recon + prior block history
    const ip = '203.0.113.222'
    const steps = [
      { path: '/wp-login.php?ref=1', httpStatus: 404, offsetMs: -24_000 },
      { path: '/_nuxt/config-probe', httpStatus: 404, offsetMs: -21_000 },
      { path: '/api/items?q=information_schema_check', httpStatus: 403, offsetMs: -18_000 },
      { path: '/backup.sql.bak', httpStatus: 404, offsetMs: -15_000 },
      { path: '/vendor/phpunit/test.php', httpStatus: 403, offsetMs: -12_000 },
      { path: '/graphql?op=introspect', httpStatus: 403, offsetMs: -9_000 },
      {
        path: '/search?q=%252e%252e%252f%2563%256f%256e%2566&blob=QzpcV2luZG93c1xTeXN0ZW0zMlxjbWQuZXhlJTIwL2MlMjB3aG9hbWklMjZ4PTk4NzY1NDMyMTA=',
        payload: 'x=\\x73\\x79\\x73\\x74\\x65\\x6d%253b%2569%2564',
        httpStatus: 403,
        offsetMs: 0
      }
    ]
    let lastResult: any = null
    for (const s of steps) {
      lastResult = evaluateManifold5D(
        { ip, method: 'GET', path: s.path, payload: s.payload || '', httpStatus: s.httpStatus },
        { tracker, offenderHistory: { priorBlocksCount: 2, priorThreats30d: 18 }, nowMs: baseNow + s.offsetMs }
      )
    }
    return {
      ok: true,
      preset: 'stealth-attack',
      labelZh: '變種雙重編碼＋跨生態系探測＋累犯攻擊模擬（Dry-Run）',
      ip,
      passedExpectation: lastResult.totalScore >= 70,
      result: lastResult
    }
  }

  if (preset === 'normal-user') {
    // Acceptance Criterion #2: Normal human browsing 20 legitimate pages (200 OK) -> MUST stay < 20 (zero false positives)
    const ip = '198.51.100.12'
    const pages = [
      '/', '/blog', '/products', '/products/tea-01', '/products/coffee-02',
      '/about', '/contact', '/faq', '/pricing', '/community',
      '/blog/healthy-aging', '/blog/energy-storage', '/search?q=tea', '/cart', '/profile',
      '/orders', '/help', '/terms', '/privacy', '/news'
    ]
    let lastResult: any = null
    pages.forEach((p, idx) => {
      // Natural human browsing spacing (random-ish 5s–18s gaps)
      const offsetMs = -(pages.length - idx) * 14_000 + (idx % 3) * 3_500
      lastResult = evaluateManifold5D(
        { ip, method: 'GET', path: p, userAgent: 'Mozilla/5.0 Chrome/131.0', httpStatus: 200 },
        { tracker, offenderHistory: { priorBlocksCount: 0, priorThreats30d: 0 }, nowMs: baseNow + offsetMs }
      )
    })
    return {
      ok: true,
      preset: 'normal-user',
      labelZh: '正常用戶連續瀏覽 20 個頁面模擬（Dry-Run 零誤報驗證）',
      ip,
      passedExpectation: lastResult.totalScore < 20,
      result: lastResult
    }
  }

  const res = evaluateManifold5D(
    {
      ip: String(body?.ip || '203.0.113.99'),
      method: String(body?.method || 'GET'),
      path: String(body?.path || '/'),
      payload: String(body?.payload || ''),
      userAgent: String(body?.userAgent || ''),
      httpStatus: body?.httpStatus !== undefined ? Number(body.httpStatus) : 403
    },
    {
      tracker,
      offenderHistory: {
        priorBlocksCount: Number(body?.priorBlocksCount || 0),
        priorThreats30d: Number(body?.priorThreats30d || 0)
      }
    }
  )
  return {
    ok: true,
    preset: 'custom',
    labelZh: '自訂 5D 正交評分乾跑驗證',
    ip: String(body?.ip || '203.0.113.99'),
    result: res
  }
})
