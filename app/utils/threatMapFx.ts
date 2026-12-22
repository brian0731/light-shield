/**
 * Light Shield · Futuristic 60fps Holographic Cyber-Defense Map FX Engine
 *
 * Renders orbital plasma attack trajectories, live incoming projectiles,
 * a rotating hexagonal emerald-cyan Light Shield forcefield around HK Origin,
 * electromagnetic interception shockwaves, deflected sparks, and counter-trace locks
 * synced in real time to either Google Maps (via OverlayView projection) or the SVG world map.
 */

export interface FxMapPoint {
  id: string
  label: string
  city?: string
  country?: string
  lat: number
  lon: number
  count: number
  blockedCount?: number
  highestSeverity?: string
  ips?: string[]
  isDemo?: boolean
}

export interface FxServerNode {
  label: string
  lat: number
  lon: number
}

export interface FxInterceptEvent {
  id: string
  time: string
  fromLabel: string
  ip: string
  severity: string
  statusLabel: string
  mode: 'DEFENDED' | 'QUEUED'
  isDemo: boolean
}

export interface FxLaunchPayload {
  fromLat: number
  fromLon: number
  fromLabel: string
  ip: string
  severity?: string
  blocked?: boolean
  statusLabel?: string
  isDemo?: boolean
}

export type GeoProjector = (lat: number, lon: number) => { x: number; y: number } | null

interface ActiveMissile {
  id: string
  fromLat: number
  fromLon: number
  fromLabel: string
  ip: string
  severity: string
  blocked: boolean
  statusLabel: string
  isDemo: boolean
  progress: number
  speed: number
  interceptAt: number
  curveSign: number
  impacted: boolean
  trailFade: number
}

interface SparkParticle {
  ox: number
  oy: number
  vx: number
  vy: number
  life: number
  maxLife: number
  size: number
  color: string
}

interface ShieldImpact {
  id: string
  angle: number
  age: number
  maxAge: number
  mode: 'DEFENDED' | 'QUEUED'
  statusLabel: string
  fromLabel: string
  fromLat: number
  fromLon: number
  curveSign: number
  sparks: SparkParticle[]
  traceProgress: number
}

const DEMO_GLOBAL_ORIGINS: FxMapPoint[] = [
  { id: 'demo-us', label: 'Ashburn, US [DEMO]', city: 'Ashburn', country: 'US', lat: 39.04, lon: -77.49, count: 14, blockedCount: 14, highestSeverity: 'CRITICAL', ips: ['203.0.113.41'], isDemo: true },
  { id: 'demo-de', label: 'Frankfurt, DE [DEMO]', city: 'Frankfurt', country: 'DE', lat: 50.11, lon: 8.68, count: 11, blockedCount: 11, highestSeverity: 'CRITICAL', ips: ['198.51.100.82'], isDemo: true },
  { id: 'demo-sg', label: 'Singapore, SG [DEMO]', city: 'Singapore', country: 'SG', lat: 1.35, lon: 103.82, count: 9, blockedCount: 9, highestSeverity: 'HIGH', ips: ['192.0.2.55'], isDemo: true },
  { id: 'demo-jp', label: 'Tokyo, JP [DEMO]', city: 'Tokyo', country: 'JP', lat: 35.68, lon: 139.69, count: 7, blockedCount: 6, highestSeverity: 'HIGH', ips: ['203.0.113.99'], isDemo: true },
  { id: 'demo-br', label: 'São Paulo, BR [DEMO]', city: 'São Paulo', country: 'BR', lat: -23.55, lon: -46.63, count: 6, blockedCount: 6, highestSeverity: 'MEDIUM', ips: ['198.51.100.19'], isDemo: true }
]

const DEMO_LABELS = [
  '⚡ 403 VIRTUAL PATCH',
  '🛡️ 403 SHIELDED',
  '⚡ SQLi INTERCEPTED',
  '🛡️ CVE BLOCKED',
  '⚡ RCE DEFLECTED'
]

function quadBezier(
  t: number,
  p0x: number,
  p0y: number,
  cpx: number,
  cpy: number,
  p1x: number,
  p1y: number
) {
  const inv = 1 - t
  return {
    x: inv * inv * p0x + 2 * inv * t * cpx + t * t * p1x,
    y: inv * inv * p0y + 2 * inv * t * cpy + t * t * p1y
  }
}

function computeArcControl(sx: number, sy: number, tx: number, ty: number, curveSign = -1) {
  const dx = tx - sx
  const dy = ty - sy
  const dist = Math.hypot(dx, dy) || 1
  const mx = (sx + tx) * 0.5
  const my = (sy + ty) * 0.5
  // Elevate arc gracefully upward so global trajectories look orbital & 3D
  const lift = Math.min(135, Math.max(26, dist * 0.27))
  let nx = -dy / dist
  let ny = dx / dist
  // Prefer arching upward on screen (negative y)
  if (ny > 0) {
    nx = -nx
    ny = -ny
  }
  const sign = curveSign >= 0 ? 1 : 0.85
  return {
    cpx: mx + nx * lift * 0.32,
    cpy: my - lift * sign + ny * lift * 0.25,
    dist
  }
}

function getSeverityPalette(severity = 'HIGH') {
  const sev = String(severity || 'HIGH').toUpperCase()
  if (sev === 'CRITICAL') {
    return {
      core: '#fff1f5',
      glow: '#ff2a55',
      mid: '#ff5138',
      arc: 'rgba(255, 58, 92, 0.34)',
      ring: '#ff335c'
    }
  }
  if (sev === 'MEDIUM' || sev === 'LOW') {
    return {
      core: '#fffbeb',
      glow: '#fbbf24',
      mid: '#f59e0b',
      arc: 'rgba(251, 191, 36, 0.28)',
      ring: '#fbbf24'
    }
  }
  return {
    core: '#fff4ed',
    glow: '#ff6438',
    mid: '#f0512c',
    arc: 'rgba(255, 96, 56, 0.30)',
    ring: '#ff6438'
  }
}

export class ThreatMapFxEngine {
  private canvas: HTMLCanvasElement
  private ctx: CanvasRenderingContext2D | null
  private projector: GeoProjector
  private onIntercept?: (ev: FxInterceptEvent) => void

  private server: FxServerNode = { label: 'Hong Kong Origin Node', lat: 22.3193, lon: 114.1694 }
  private points: FxMapPoint[] = []
  private enabled = true
  private rafId: number | null = null
  private lastTs = 0
  private elapsed = 0
  private width = 0
  private height = 0

  private missiles: ActiveMissile[] = []
  private impacts: ShieldImpact[] = []
  private shieldEnergyFlash = 0
  private lastImpactAngle = 0
  private ambientCooldown = 0.15
  private pointCursor = 0
  private demoQueue: Array<{ delay: number; payload: FxLaunchPayload }> = []
  private demoActiveUntil = 0
  private seq = 0

  constructor(
    canvas: HTMLCanvasElement,
    projector: GeoProjector,
    onIntercept?: (ev: FxInterceptEvent) => void
  ) {
    this.canvas = canvas
    this.ctx = canvas.getContext('2d')
    this.projector = projector
    this.onIntercept = onIntercept
    this.resize()
  }

  getCanvas() {
    return this.canvas
  }

  setProjector(projector: GeoProjector) {
    this.projector = projector
  }

  setData(server: FxServerNode, points: FxMapPoint[]) {
    if (server && typeof server.lat === 'number' && typeof server.lon === 'number') {
      this.server = server
    }
    const prevCount = this.points.length
    this.points = Array.isArray(points) ? points : []
    // As soon as hotspots appear and no missiles are flying yet, launch immediately so animation starts at once
    if (this.points.length > 0 && prevCount === 0 && this.missiles.length === 0) {
      this.ambientCooldown = 0.05
    }
  }

  setEnabled(enabled: boolean) {
    this.enabled = enabled
    if (!enabled) {
      this.clearCanvas()
    } else if (!this.rafId) {
      this.start()
    }
  }

  resize() {
    const rect = this.canvas.getBoundingClientRect()
    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    this.width = Math.max(1, Math.floor(rect.width))
    this.height = Math.max(1, Math.floor(rect.height))
    const targetW = Math.floor(this.width * dpr)
    const targetH = Math.floor(this.height * dpr)
    if (this.canvas.width !== targetW || this.canvas.height !== targetH) {
      this.canvas.width = targetW
      this.canvas.height = targetH
    }
    if (this.ctx) {
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
  }

  launchMissile(payload: FxLaunchPayload) {
    if (!this.enabled) return
    if (this.missiles.length >= 14) {
      this.missiles.shift()
    }
    const sev = String(payload.severity || 'HIGH').toUpperCase()
    const speed =
      sev === 'CRITICAL'
        ? 0.56 + Math.random() * 0.16
        : 0.44 + Math.random() * 0.14
    this.missiles.push({
      id: `msl_${++this.seq}`,
      fromLat: payload.fromLat,
      fromLon: payload.fromLon,
      fromLabel: payload.fromLabel || 'Unknown Origin',
      ip: payload.ip || '',
      severity: sev,
      blocked: payload.blocked !== false,
      statusLabel:
        payload.statusLabel ||
        (payload.blocked !== false ? '⚡ 403 SHIELDED' : '👁️ NODE-0 REVIEW'),
      isDemo: Boolean(payload.isDemo),
      progress: 0,
      speed,
      interceptAt: 0.89,
      curveSign: this.seq % 2 === 0 ? 1 : -1,
      impacted: false,
      trailFade: 1
    })
  }

  /**
   * Triggers a clearly labeled [DEMO] choreographed attack-and-defense wave so Node 0
   * can preview the full shield interception animation even when real traffic is quiet.
   */
  triggerDemoWave() {
    const sources = this.points.length > 0 ? this.points.slice(0, 6) : DEMO_GLOBAL_ORIGINS
    this.demoActiveUntil = this.elapsed + 10.5
    this.demoQueue = []
    sources.forEach((pt, idx) => {
      this.demoQueue.push({
        delay: idx * 0.42,
        payload: {
          fromLat: pt.lat,
          fromLon: pt.lon,
          fromLabel: pt.label,
          ip: pt.ips?.[0] || '203.0.113.88',
          severity: pt.highestSeverity || (idx % 2 === 0 ? 'CRITICAL' : 'HIGH'),
          blocked: true,
          statusLabel: DEMO_LABELS[idx % DEMO_LABELS.length],
          isDemo: true
        }
      })
    })
    // Second rapid follow-up salvo for dramatic futuristic defense cascade
    sources.slice(0, 3).forEach((pt, idx) => {
      this.demoQueue.push({
        delay: 2.6 + idx * 0.36,
        payload: {
          fromLat: pt.lat,
          fromLon: pt.lon,
          fromLabel: pt.label,
          ip: pt.ips?.[0] || '198.51.100.77',
          severity: 'CRITICAL',
          blocked: true,
          statusLabel: '🛡️ LIGHT SHIELD OK',
          isDemo: true
        }
      })
    })
  }

  start() {
    if (this.rafId !== null) return
    this.lastTs = performance.now()
    const loop = (ts: number) => {
      this.rafId = requestAnimationFrame(loop)
      const dt = Math.min(0.05, Math.max(0.001, (ts - this.lastTs) / 1000))
      this.lastTs = ts
      if (this.enabled && !document.hidden) {
        try {
          if (this.width <= 1 || this.height <= 1) {
            this.resize()
          }
          this.tick(dt)
          this.draw()
        } catch {
          // Never allow a single frame error to kill the 60fps animation loop
        }
      }
    }
    this.rafId = requestAnimationFrame(loop)
  }

  stop() {
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId)
      this.rafId = null
    }
    this.clearCanvas()
  }

  destroy() {
    this.stop()
    this.missiles = []
    this.impacts = []
    this.demoQueue = []
  }

  private clearCanvas() {
    if (!this.ctx) return
    this.ctx.clearRect(0, 0, this.width, this.height)
  }

  private spawnImpact(missile: ActiveMissile, sx: number, sy: number, tx: number, ty: number) {
    const angle = Math.atan2(sy - ty, sx - tx)
    const mode: 'DEFENDED' | 'QUEUED' = missile.blocked ? 'DEFENDED' : 'QUEUED'

    const sparks: SparkParticle[] = []
    const sparkCount = missile.severity === 'CRITICAL' ? 14 : 10
    for (let i = 0; i < sparkCount; i++) {
      // Deflect outward from shield tangent & normal (never piercing inward!)
      const spread = (Math.random() - 0.5) * 1.9
      const dir = angle + spread
      const spd = 34 + Math.random() * 82
      sparks.push({
        ox: 0,
        oy: 0,
        vx: Math.cos(dir) * spd,
        vy: Math.sin(dir) * spd,
        life: 0,
        maxLife: 0.42 + Math.random() * 0.42,
        size: 1.4 + Math.random() * 2.1,
        color:
          mode === 'DEFENDED'
            ? i % 3 === 0
              ? '#ffffff'
              : i % 2 === 0
                ? '#00ffd5'
                : '#2dd47e'
            : '#f5c451'
      })
    }

    this.impacts.push({
      id: `imp_${++this.seq}`,
      angle,
      age: 0,
      maxAge: 1.65,
      mode,
      statusLabel: missile.statusLabel,
      fromLabel: missile.fromLabel,
      fromLat: missile.fromLat,
      fromLon: missile.fromLon,
      curveSign: missile.curveSign,
      sparks,
      traceProgress: 0
    })
    if (this.impacts.length > 10) {
      this.impacts.shift()
    }

    this.shieldEnergyFlash = Math.min(1, this.shieldEnergyFlash + 0.72)
    this.lastImpactAngle = angle

    if (this.onIntercept) {
      const now = new Date()
      const hh = String(now.getHours()).padStart(2, '0')
      const mm = String(now.getMinutes()).padStart(2, '0')
      const ss = String(now.getSeconds()).padStart(2, '0')
      this.onIntercept({
        id: missile.id,
        time: `${hh}:${mm}:${ss}`,
        fromLabel: missile.fromLabel,
        ip: missile.ip,
        severity: missile.severity,
        statusLabel: missile.statusLabel,
        mode,
        isDemo: missile.isDemo
      })
    }
  }

  private tick(dt: number) {
    this.elapsed += dt
    this.shieldEnergyFlash = Math.max(0, this.shieldEnergyFlash - dt * 1.8)

    // Process scheduled demo wave launches
    if (this.demoQueue.length > 0) {
      for (let i = this.demoQueue.length - 1; i >= 0; i--) {
        this.demoQueue[i].delay -= dt
        if (this.demoQueue[i].delay <= 0) {
          const item = this.demoQueue.splice(i, 1)[0]
          this.launchMissile(item.payload)
        }
      }
    }

    // Ambient live-stream loop from real GeoIP attack hotspots
    if (this.points.length > 0) {
      this.ambientCooldown -= dt
      if (this.ambientCooldown <= 0 && this.missiles.length < 6) {
        const pt = this.points[this.pointCursor % this.points.length]
        this.pointCursor = (this.pointCursor + 1) % this.points.length
        const isBlocked = (pt.blockedCount || 0) > 0 || pt.highestSeverity === 'CRITICAL'
        this.launchMissile({
          fromLat: pt.lat,
          fromLon: pt.lon,
          fromLabel: pt.label,
          ip: pt.ips?.[0] || '',
          severity: pt.highestSeverity || 'HIGH',
          blocked: isBlocked,
          statusLabel: isBlocked ? '🛡️ 403 SHIELDED' : '👁️ AI TRACKING',
          isDemo: false
        })
        this.ambientCooldown = Math.max(0.75, 1.85 - Math.min(0.9, this.points.length * 0.08))
      }
    }

    const srvPx = this.projector(this.server.lat, this.server.lon)

    // Advance missiles
    for (let i = this.missiles.length - 1; i >= 0; i--) {
      const m = this.missiles[i]
      if (!m.impacted) {
        m.progress += m.speed * dt
        if (m.progress >= m.interceptAt) {
          m.progress = m.interceptAt
          m.impacted = true
          if (srvPx) {
            const srcPx = this.projector(m.fromLat, m.fromLon)
            if (srcPx) {
              this.spawnImpact(m, srcPx.x, srcPx.y, srvPx.x, srvPx.y)
            }
          }
        }
      } else {
        m.trailFade -= dt * 2.8
        if (m.trailFade <= 0) {
          this.missiles.splice(i, 1)
        }
      }
    }

    // Advance shield impacts & sparks
    for (let i = this.impacts.length - 1; i >= 0; i--) {
      const imp = this.impacts[i]
      imp.age += dt
      imp.traceProgress = Math.min(1, imp.traceProgress + dt * 1.65)
      for (const sp of imp.sparks) {
        sp.life += dt
        sp.ox += sp.vx * dt
        sp.oy += sp.vy * dt
        sp.vx *= 0.94
        sp.vy *= 0.94
      }
      if (imp.age >= imp.maxAge) {
        this.impacts.splice(i, 1)
      }
    }
  }

  private drawHexagonPath(ctx: CanvasRenderingContext2D, cx: number, cy: number, r: number, rotation: number) {
    ctx.beginPath()
    for (let i = 0; i < 6; i++) {
      const a = rotation + (i * Math.PI) / 3
      const x = cx + Math.cos(a) * r
      const y = cy + Math.sin(a) * r
      if (i === 0) ctx.moveTo(x, y)
      else ctx.lineTo(x, y)
    }
    ctx.closePath()
  }

  private drawHudBrackets(ctx: CanvasRenderingContext2D) {
    const pad = 10
    const len = 18
    const w = this.width
    const h = this.height

    ctx.save()
    ctx.strokeStyle = 'rgba(0, 245, 196, 0.34)'
    ctx.lineWidth = 1.5
    ctx.beginPath()
    // Top-left
    ctx.moveTo(pad, pad + len)
    ctx.lineTo(pad, pad)
    ctx.lineTo(pad + len, pad)
    // Top-right
    ctx.moveTo(w - pad - len, pad)
    ctx.lineTo(w - pad, pad)
    ctx.lineTo(w - pad, pad + len)
    // Bottom-left
    ctx.moveTo(pad, h - pad - len)
    ctx.lineTo(pad, h - pad)
    ctx.lineTo(pad + len, h - pad)
    // Bottom-right
    ctx.moveTo(w - pad - len, h - pad)
    ctx.lineTo(w - pad, h - pad)
    ctx.lineTo(w - pad, h - pad - len)
    ctx.stroke()

    // Subtle sci-fi coordinate ruler ticks along bottom edge
    ctx.strokeStyle = 'rgba(0, 245, 196, 0.14)'
    ctx.lineWidth = 1
    ctx.beginPath()
    const step = 48
    for (let x = pad + 32; x < w - pad - 32; x += step) {
      ctx.moveTo(x, h - pad)
      ctx.lineTo(x, h - pad - 4)
    }
    ctx.stroke()
    ctx.restore()
  }

  private drawOriginReticle(ctx: CanvasRenderingContext2D, pt: FxMapPoint, x: number, y: number) {
    const pal = getSeverityPalette(pt.highestSeverity)
    const rawPhase = this.elapsed * 0.9 + Math.abs(Number(pt.lat) || 0) * 0.17
    const pulse = ((rawPhase % 1) + 1) % 1
    const ringR = Math.max(2, 8 + pulse * 18)

    ctx.save()
    // Expanding crimson threat pulse
    ctx.beginPath()
    ctx.arc(x, y, ringR, 0, Math.PI * 2)
    ctx.strokeStyle = pal.ring
    ctx.globalAlpha = (1 - pulse) * 0.65
    ctx.lineWidth = 1.4
    ctx.stroke()

    // Rotating tactical lock ring
    ctx.globalAlpha = 0.8
    ctx.translate(x, y)
    ctx.rotate(this.elapsed * 0.75)
    ctx.strokeStyle = pal.glow
    ctx.lineWidth = 1.3
    ctx.setLineDash([4, 5])
    ctx.beginPath()
    ctx.arc(0, 0, 11, 0, Math.PI * 2)
    ctx.stroke()
    ctx.setLineDash([])

    // Demo beacon core (since demo points aren't real Google Map markers)
    if (pt.isDemo) {
      ctx.beginPath()
      ctx.arc(0, 0, 4, 0, Math.PI * 2)
      ctx.fillStyle = pal.glow
      ctx.fill()
      ctx.font = '700 10px Consolas, monospace'
      ctx.fillStyle = 'rgba(255, 224, 214, 0.92)'
      ctx.textAlign = 'center'
      ctx.fillText(pt.city || pt.label, 0, -15)
    }
    ctx.restore()
  }

  private drawShieldDome(ctx: CanvasRenderingContext2D, tx: number, ty: number, shieldR: number) {
    const breathe = 1 + Math.sin(this.elapsed * 2.6) * 0.045
    const flash = this.shieldEnergyFlash

    ctx.save()
    // 1. Ambient rotating holographic radar sweep centered on HK Origin
    const sweepAngle = this.elapsed * 0.85
    const sweepRadius = Math.min(180, Math.max(95, this.width * 0.18))
    const sweepGrad = ctx.createRadialGradient(tx, ty, 6, tx, ty, sweepRadius)
    sweepGrad.addColorStop(0, 'rgba(0, 245, 196, 0.20)')
    sweepGrad.addColorStop(0.55, 'rgba(0, 245, 196, 0.06)')
    sweepGrad.addColorStop(1, 'rgba(0, 245, 196, 0)')

    ctx.beginPath()
    ctx.moveTo(tx, ty)
    ctx.arc(tx, ty, sweepRadius, sweepAngle - 0.55, sweepAngle)
    ctx.closePath()
    ctx.fillStyle = sweepGrad
    ctx.fill()

    // Leading radar sweep ray
    ctx.beginPath()
    ctx.moveTo(tx, ty)
    ctx.lineTo(tx + Math.cos(sweepAngle) * sweepRadius, ty + Math.sin(sweepAngle) * sweepRadius)
    ctx.strokeStyle = 'rgba(0, 255, 213, 0.34)'
    ctx.lineWidth = 1.2
    ctx.stroke()

    // 2. Radial forcefield glow
    const domeGrad = ctx.createRadialGradient(tx, ty, 3, tx, ty, shieldR * 1.45)
    domeGrad.addColorStop(0, `rgba(0, 255, 213, ${0.34 + flash * 0.28})`)
    domeGrad.addColorStop(0.65, `rgba(45, 212, 126, ${0.14 + flash * 0.22})`)
    domeGrad.addColorStop(1, 'rgba(45, 212, 126, 0)')
    ctx.beginPath()
    ctx.arc(tx, ty, shieldR * 1.45, 0, Math.PI * 2)
    ctx.fillStyle = domeGrad
    ctx.fill()

    // 3. Outer counter-rotating tactical arc segments
    ctx.save()
    ctx.translate(tx, ty)
    ctx.rotate(-this.elapsed * 0.55)
    ctx.strokeStyle = `rgba(0, 245, 196, ${0.42 + flash * 0.42})`
    ctx.lineWidth = 1.5
    ctx.setLineDash([8, 6, 3, 6])
    ctx.beginPath()
    ctx.arc(0, 0, shieldR * 1.18 * breathe, 0, Math.PI * 2)
    ctx.stroke()
    ctx.setLineDash([])
    ctx.restore()

    // 4. Primary Hexagonal Energy Shield Lattice
    const hexRot = this.elapsed * 0.28
    this.drawHexagonPath(ctx, tx, ty, shieldR * breathe, hexRot)
    ctx.fillStyle = `rgba(0, 245, 196, ${0.07 + flash * 0.16})`
    ctx.fill()
    ctx.strokeStyle = `rgba(0, 255, 213, ${0.72 + flash * 0.28})`
    ctx.lineWidth = 1.7 + flash * 1.1
    ctx.shadowColor = '#00ffd5'
    ctx.shadowBlur = 10 + flash * 14
    ctx.stroke()
    ctx.shadowBlur = 0

    // Inner hexagonal resonance lattice
    this.drawHexagonPath(ctx, tx, ty, shieldR * 0.58 * breathe, -hexRot * 1.3)
    ctx.strokeStyle = `rgba(126, 240, 181, ${0.42 + flash * 0.35})`
    ctx.lineWidth = 1
    ctx.stroke()

    // 5. Directional shield flare arc right where the latest attack struck
    if (flash > 0.04) {
      ctx.beginPath()
      ctx.arc(tx, ty, shieldR * 1.04, this.lastImpactAngle - 0.65, this.lastImpactAngle + 0.65)
      ctx.strokeStyle = `rgba(175, 255, 242, ${flash})`
      ctx.lineWidth = 4.2
      ctx.shadowColor = '#00ffd5'
      ctx.shadowBlur = 18
      ctx.stroke()
      ctx.shadowBlur = 0
    }

    // 6. Central reactor core dot
    ctx.beginPath()
    ctx.arc(tx, ty, 5, 0, Math.PI * 2)
    ctx.fillStyle = '#00ffd5'
    ctx.shadowColor = '#00ffd5'
    ctx.shadowBlur = 12
    ctx.fill()
    ctx.shadowBlur = 0

    ctx.beginPath()
    ctx.arc(tx, ty, 2.2, 0, Math.PI * 2)
    ctx.fillStyle = '#ffffff'
    ctx.fill()

    ctx.restore()
  }

  private draw() {
    const ctx = this.ctx
    if (!ctx) return
    ctx.clearRect(0, 0, this.width, this.height)

    this.drawHudBrackets(ctx)

    const srvPx = this.projector(this.server.lat, this.server.lon)
    if (!srvPx) return

    const shieldR = Math.max(22, Math.min(32, this.width * 0.036))

    // Active display origins (real hotspots, or demo nodes while demo wave is running)
    const displayOrigins: FxMapPoint[] =
      this.points.length > 0
        ? this.points
        : this.elapsed < this.demoActiveUntil
          ? DEMO_GLOBAL_ORIGINS
          : []

    // 1. Draw persistent curved orbital trajectory paths + origin reticles
    for (let i = 0; i < displayOrigins.length; i++) {
      const pt = displayOrigins[i]
      const srcPx = this.projector(pt.lat, pt.lon)
      if (!srcPx) continue
      const pal = getSeverityPalette(pt.highestSeverity)
      const { cpx, cpy } = computeArcControl(srcPx.x, srcPx.y, srvPx.x, srvPx.y, i % 2 === 0 ? 1 : -1)

      ctx.save()
      // Soft glowing orbital track
      ctx.beginPath()
      ctx.moveTo(srcPx.x, srcPx.y)
      ctx.quadraticCurveTo(cpx, cpy, srvPx.x, srvPx.y)
      ctx.strokeStyle = pal.arc
      ctx.lineWidth = 1.35
      ctx.stroke()

      // Animated flowing energy dashes along the arc
      ctx.beginPath()
      ctx.moveTo(srcPx.x, srcPx.y)
      ctx.quadraticCurveTo(cpx, cpy, srvPx.x, srvPx.y)
      ctx.strokeStyle = pal.glow
      ctx.globalAlpha = 0.42
      ctx.lineWidth = 1.2
      ctx.setLineDash([5, 14])
      ctx.lineDashOffset = -this.elapsed * 34
      ctx.stroke()
      ctx.setLineDash([])
      ctx.restore()

      this.drawOriginReticle(ctx, pt, srcPx.x, srcPx.y)
    }

    // 2. Draw flying plasma attack projectiles with fiery comet tails
    for (const m of this.missiles) {
      const srcPx = this.projector(m.fromLat, m.fromLon)
      if (!srcPx) continue
      const pal = getSeverityPalette(m.severity)
      const { cpx, cpy } = computeArcControl(srcPx.x, srcPx.y, srvPx.x, srvPx.y, m.curveSign)

      const headT = m.progress
      const tailLen = 0.24
      const tailStart = Math.max(0, headT - tailLen)
      const segments = 14

      ctx.save()
      ctx.globalAlpha = Math.max(0, m.trailFade)

      // Multi-segment tapered plasma comet tail
      for (let s = 0; s < segments; s++) {
        const t0 = tailStart + ((headT - tailStart) * s) / segments
        const t1 = tailStart + ((headT - tailStart) * (s + 1)) / segments
        const p0 = quadBezier(t0, srcPx.x, srcPx.y, cpx, cpy, srvPx.x, srvPx.y)
        const p1 = quadBezier(t1, srcPx.x, srcPx.y, cpx, cpy, srvPx.x, srvPx.y)
        const ratio = (s + 1) / segments

        ctx.beginPath()
        ctx.moveTo(p0.x, p0.y)
        ctx.lineTo(p1.x, p1.y)
        ctx.strokeStyle = ratio > 0.72 ? pal.core : ratio > 0.35 ? pal.glow : pal.mid
        ctx.globalAlpha = Math.max(0, m.trailFade) * ratio * 0.92
        ctx.lineWidth = 1 + ratio * 3.2
        ctx.lineCap = 'round'
        ctx.stroke()
      }

      // Luminous plasma warhead core (only before impact)
      if (!m.impacted) {
        const head = quadBezier(headT, srcPx.x, srcPx.y, cpx, cpy, srvPx.x, srvPx.y)
        ctx.shadowColor = pal.glow
        ctx.shadowBlur = 16
        ctx.beginPath()
        ctx.arc(head.x, head.y, 4.4, 0, Math.PI * 2)
        ctx.fillStyle = pal.glow
        ctx.fill()

        ctx.beginPath()
        ctx.arc(head.x, head.y, 2.2, 0, Math.PI * 2)
        ctx.fillStyle = pal.core
        ctx.fill()
        ctx.shadowBlur = 0
      }
      ctx.restore()
    }

    // 3. Draw HK ORIGIN Hexagonal Light Shield Forcefield
    this.drawShieldDome(ctx, srvPx.x, srvPx.y, shieldR)

    // 4. Draw Interception Shockwaves, Deflected Sparks, Counter-Trace & Floating Cyber Badges
    for (const imp of this.impacts) {
      const normAge = Math.min(1, imp.age / imp.maxAge)
      const hitX = srvPx.x + Math.cos(imp.angle) * shieldR
      const hitY = srvPx.y + Math.sin(imp.angle) * shieldR
      const isDef = imp.mode === 'DEFENDED'
      const primary = isDef ? '#00ffd5' : '#f5c451'
      const secondary = isDef ? '#2dd47e' : '#fbbf24'

      ctx.save()
      // Dual expanding electromagnetic shockwave rings
      const r1 = 6 + normAge * 44
      ctx.beginPath()
      ctx.arc(hitX, hitY, r1, 0, Math.PI * 2)
      ctx.strokeStyle = primary
      ctx.globalAlpha = Math.max(0, (1 - normAge) * 0.92)
      ctx.lineWidth = 2.2 * (1 - normAge * 0.6)
      ctx.stroke()

      if (normAge > 0.12) {
        const r2 = 4 + (normAge - 0.12) * 58
        ctx.beginPath()
        ctx.arc(hitX, hitY, r2, 0, Math.PI * 2)
        ctx.strokeStyle = secondary
        ctx.globalAlpha = Math.max(0, (1 - normAge) * 0.55)
        ctx.lineWidth = 1.2
        ctx.stroke()
      }

      // Brief cyan counter-trace lock beam pulsing back along arc toward attacker origin
      if (isDef && imp.traceProgress < 0.98) {
        const srcPx = this.projector(imp.fromLat, imp.fromLon)
        if (srcPx) {
          const { cpx, cpy } = computeArcControl(srcPx.x, srcPx.y, srvPx.x, srvPx.y, imp.curveSign)
          const tBack = 1 - imp.traceProgress
          const pBack = quadBezier(tBack, srcPx.x, srcPx.y, cpx, cpy, srvPx.x, srvPx.y)
          ctx.beginPath()
          ctx.arc(pBack.x, pBack.y, 3.2, 0, Math.PI * 2)
          ctx.fillStyle = '#00ffd5'
          ctx.globalAlpha = (1 - imp.traceProgress) * 0.85
          ctx.shadowColor = '#00ffd5'
          ctx.shadowBlur = 10
          ctx.fill()
          ctx.shadowBlur = 0
        }
      }

      // Deflected plasma sparks (anchored to live HK shield impact point even while panning!)
      for (const sp of imp.sparks) {
        if (sp.life >= sp.maxLife) continue
        const alpha = Math.max(0, 1 - sp.life / sp.maxLife)
        const spRadius = Math.max(0.25, sp.size * alpha)
        ctx.beginPath()
        ctx.arc(hitX + sp.ox, hitY + sp.oy, spRadius, 0, Math.PI * 2)
        ctx.fillStyle = sp.color
        ctx.globalAlpha = alpha
        ctx.fill()
      }

      // Floating holographic interception badge (`⚡ 403 SHIELDED`)
      const badgeAlpha = normAge < 0.15 ? normAge / 0.15 : Math.max(0, 1 - (normAge - 0.15) / 0.85)
      const floatY = hitY - 18 - normAge * 26
      ctx.globalAlpha = badgeAlpha
      ctx.font = '700 10.5px Consolas, "Courier New", monospace'
      const text = imp.statusLabel
      const tw = ctx.measureText(text).width
      const bx = hitX - tw / 2 - 7
      const by = floatY - 11
      const bw = tw + 14
      const bh = 18

      ctx.fillStyle = isDef ? 'rgba(6, 26, 24, 0.88)' : 'rgba(30, 22, 6, 0.88)'
      ctx.strokeStyle = primary
      ctx.lineWidth = 1
      ctx.beginPath()
      if (typeof ctx.roundRect === 'function') {
        ctx.roundRect(bx, by, bw, bh, 5)
      } else {
        ctx.rect(bx, by, bw, bh)
      }
      ctx.fill()
      ctx.stroke()

      ctx.fillStyle = isDef ? '#9effef' : '#fde68a'
      ctx.textAlign = 'center'
      ctx.textBaseline = 'middle'
      ctx.fillText(text, hitX, floatY - 2)
      ctx.restore()
    }
  }
}
