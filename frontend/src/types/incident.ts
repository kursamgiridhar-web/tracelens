export type Severity = 'SEV-1' | 'SEV-2' | 'SEV-3' | 'SEV-4'
export type AlertStatus = 'active' | 'correlated'
export type AgentStepStatus = 'complete' | 'running' | 'pending'
export type TelemetryKind = 'metric' | 'log' | 'trace'

export interface Incident {
  id: string
  service: string
  severity: Severity
  startedAt: string
  elapsedSeconds: number
  sloBurnRate: number
  summary: string
  affectedRegion: string
  affectedUsers: string
}

export interface AlertItem {
  id: string
  title: string
  service: string
  severity: Severity
  timestamp: string
  status: AlertStatus
  source: string
  detail: string
}

export interface AgentStep {
  id: string
  title: string
  timestamp: string
  status: AgentStepStatus
  source: string
  summary: string
  toolInput?: string
  toolOutput?: string
  queryLanguage?: string
  finding?: string
}

export interface TelemetryEvidence {
  id: string
  kind: TelemetryKind
  timestamp: string
  source: string
  title: string
  value: string
  detail: string
  samples?: number[]
  level?: 'INFO' | 'WARN' | 'ERROR'
  message?: string
  traceId?: string
  spans?: Array<{
    name: string
    durationMs: number
    startMs: number
    status: 'ok' | 'error'
  }>
}

export interface RemediationAction {
  id: string
  title: string
  description: string
  risk: 'Low' | 'Medium' | 'High'
  command: string
  diff: string
  rollback: string
}
