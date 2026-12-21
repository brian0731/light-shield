import { ShieldStore } from './auditStore.mjs'

let singletonStore: ShieldStore | null = null

export function getShieldStore(): ShieldStore {
  if (!singletonStore) {
    singletonStore = new ShieldStore()
  }
  return singletonStore
}
