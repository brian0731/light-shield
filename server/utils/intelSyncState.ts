export interface IntelSyncStatus {
  running: boolean
  mode: string
  days: number
  ecosystems: string[]
  currentEcosystem: string
  completedSteps: number
  totalSteps: number
  savedCount: number
  storage: string
  startedAt: string | null
  finishedAt: string | null
  errors: string[]
}

const syncState: IntelSyncStatus = {
  running: false,
  mode: 'idle',
  days: 365,
  ecosystems: ['NODEJS', 'MYSQL', 'PHP', 'NGINX'],
  currentEcosystem: '',
  completedSteps: 0,
  totalSteps: 0,
  savedCount: 0,
  storage: 'local-json-fallback',
  startedAt: null,
  finishedAt: null,
  errors: []
}

export function getIntelSyncStatus(): IntelSyncStatus {
  return { ...syncState, errors: [...syncState.errors], ecosystems: [...syncState.ecosystems] }
}

export function updateIntelSyncStatus(patch: Partial<IntelSyncStatus>) {
  Object.assign(syncState, patch)
}
