import { ShieldStore } from './auditStore.mjs'
import { EdgeWafStore } from './edgeWafEngine.mjs'
import { GeoCache } from './geoLookup.mjs'

let singletonStore: ShieldStore | null = null
let singletonGeo: GeoCache | null = null
let singletonEdge: EdgeWafStore | null = null

export function getShieldStore(): ShieldStore {
  if (!singletonStore) {
    singletonStore = new ShieldStore()
  }
  return singletonStore
}

export function getGeoCache(): GeoCache {
  if (!singletonGeo) {
    singletonGeo = new GeoCache()
  }
  return singletonGeo
}

export function getEdgeWafStore(): EdgeWafStore {
  if (!singletonEdge) {
    singletonEdge = new EdgeWafStore()
  }
  return singletonEdge
}
