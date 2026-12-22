/**
 * Lightweight, zero-dependency, disk-cached GeoIP resolver for Light Shield Threat Map.
 * - Strictly honest (Light Protocol): never fabricates fake cities for private/loopback/TEST IPs.
 * - Caches resolved results in `<dataDir>/geo-cache.json` for 30 days to avoid external spam.
 * - Caps per-request live lookups and enforces short timeouts so the dashboard never stalls.
 */

import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'

const GEO_TTL_MS = 30 * 24 * 60 * 60 * 1000 // 30 days

export function isNonPublicOrTestIp(ip) {
  const s = String(ip || '').trim().replace(/^::ffff:/i, '')
  const fam = net.isIP(s)
  if (fam === 0) return true
  if (fam === 6) {
    const low = s.toLowerCase()
    return low === '::1' || low === '::' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80:')
  }
  const parts = s.split('.').map(Number)
  const [a, b, c] = parts
  if (a === 10 || a === 127 || a === 0) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  // RFC 5737 documentation / test ranges used by dashboard presets
  if (a === 192 && b === 0 && c === 2) return true
  if (a === 198 && b === 51 && c === 100) return true
  if (a === 203 && b === 0 && c === 113) return true
  return false
}

export function isRfc5737TestIp(ip) {
  const s = String(ip || '').trim().replace(/^::ffff:/i, '')
  if (net.isIP(s) !== 4) return false
  const [a, b, c] = s.split('.').map(Number)
  return (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  )
}

export class GeoCache {
  constructor(dataDir = path.resolve(process.cwd(), 'data')) {
    this.dataDir = dataDir
    this.cacheFile = path.join(this.dataDir, 'geo-cache.json')
    this.memory = null
  }

  _load() {
    if (this.memory) return this.memory
    try {
      if (fs.existsSync(this.cacheFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8'))
        if (parsed && typeof parsed === 'object') {
          this.memory = parsed
          return this.memory
        }
      }
    } catch {
      // ignore corrupted cache and rebuild cleanly
    }
    this.memory = {}
    return this.memory
  }

  _save() {
    try {
      fs.mkdirSync(this.dataDir, { recursive: true })
      const tmp = `${this.cacheFile}.${process.pid}.tmp`
      fs.writeFileSync(tmp, JSON.stringify(this.memory, null, 2), 'utf8')
      try {
        fs.renameSync(tmp, this.cacheFile)
      } catch {
        fs.writeFileSync(this.cacheFile, JSON.stringify(this.memory, null, 2), 'utf8')
      } finally {
        if (fs.existsSync(tmp)) {
          try {
            fs.unlinkSync(tmp)
          } catch {
            // ignore
          }
        }
      }
    } catch {
      // non-fatal cache write error
    }
  }

  getCached(ip, nowMs = Date.now()) {
    const cleaned = String(ip || '').trim().replace(/^::ffff:/i, '')
    if (!cleaned) return null
    if (isRfc5737TestIp(cleaned)) {
      return {
        ip: cleaned,
        resolved: false,
        isTestRange: true,
        country: 'Simulated Lab',
        countryCode: 'TEST',
        city: 'RFC-5737 Test Net',
        label: '模擬演練網段 [TEST]',
        lat: null,
        lon: null,
        isp: 'Light Shield Simulator'
      }
    }
    if (isNonPublicOrTestIp(cleaned)) {
      return {
        ip: cleaned,
        resolved: false,
        isPrivate: true,
        country: 'Local / Private',
        countryCode: 'LAN',
        city: 'Internal Network',
        label: '本機／內網 IP',
        lat: null,
        lon: null,
        isp: 'Private Network'
      }
    }
    const cache = this._load()
    const entry = cache[cleaned]
    if (entry && entry.cachedAtMs && nowMs - entry.cachedAtMs < GEO_TTL_MS) {
      return entry
    }
    return null
  }

  setCached(ip, record) {
    const cleaned = String(ip || '').trim().replace(/^::ffff:/i, '')
    if (!cleaned) return
    const cache = this._load()
    cache[cleaned] = { ...record, ip: cleaned, cachedAtMs: Date.now() }
    // Keep cache bounded to 1500 IPs
    const keys = Object.keys(cache)
    if (keys.length > 1500) {
      for (const k of keys.slice(0, keys.length - 1500)) {
        delete cache[k]
      }
    }
    this._save()
  }

  async lookupMany(ips = [], options = {}) {
    const maxLiveLookups = Number(options.maxLiveLookups ?? 6)
    const timeoutMs = Number(options.timeoutMs ?? 2200)
    const fetcher = options.fetcher || globalThis.fetch
    const unique = [...new Set(ips.map((ip) => String(ip || '').trim().replace(/^::ffff:/i, '')).filter(Boolean))]

    const results = {}
    const toFetch = []

    for (const ip of unique) {
      const hit = this.getCached(ip)
      if (hit) {
        results[ip] = hit
      } else {
        toFetch.push(ip)
      }
    }

    const batch = toFetch.slice(0, maxLiveLookups)
    if (batch.length > 0 && typeof fetcher === 'function' && options.disableNetwork !== true) {
      await Promise.all(
        batch.map(async (ip) => {
          const controller = new AbortController()
          const timer = setTimeout(() => controller.abort(), timeoutMs)
          try {
            const url = `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,lat,lon,isp`
            const resp = await fetcher(url, { signal: controller.signal })
            if (!resp.ok) throw new Error(`HTTP ${resp.status}`)
            const data = await resp.json()
            if (data?.status === 'success' && typeof data.lat === 'number' && typeof data.lon === 'number') {
              const city = String(data.city || data.regionName || '').trim()
              const country = String(data.country || '').trim()
              const label = city && country ? `${city}, ${country}` : country || city || 'Unknown'
              const rec = {
                ip,
                resolved: true,
                country,
                countryCode: String(data.countryCode || ''),
                city,
                label,
                lat: data.lat,
                lon: data.lon,
                isp: String(data.isp || '')
              }
              this.setCached(ip, rec)
              results[ip] = rec
            } else {
              const fallback = {
                ip,
                resolved: false,
                country: 'Unknown',
                countryCode: '--',
                city: '',
                label: '未知地區',
                lat: null,
                lon: null,
                isp: ''
              }
              this.setCached(ip, fallback)
              results[ip] = fallback
            }
          } catch {
            // Do not permanently cache transient network timeout
            results[ip] = {
              ip,
              resolved: false,
              country: 'Pending',
              countryCode: '--',
              city: '',
              label: '定位中 / 暫無法查詢',
              lat: null,
              lon: null,
              isp: ''
            }
          } finally {
            clearTimeout(timer)
          }
        })
      )
    }

    for (const ip of toFetch.slice(maxLiveLookups)) {
      results[ip] = {
        ip,
        resolved: false,
        country: 'Queued',
        countryCode: '--',
        city: '',
        label: '等待定位',
        lat: null,
        lon: null,
        isp: ''
      }
    }

    return results
  }
}
