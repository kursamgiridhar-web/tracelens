export interface Organization {
  id: string
  name: string
  slug: string
}

export interface Project {
  id: string
  organization_id: string
  name: string
  slug: string
}

export interface Incident {
  id: string
  project_id: string
  title: string
  description: string
  status: string
  occurred_at: string
}

export interface ComponentRecord {
  id: string
  project_id: string
  external_id: string
  name: string
  kind: string
  environment: string
  region: string | null
}

export interface Remediation {
  id: string
  title: string
  strategy: string
  root_cause_confidence: number | null
  historical_success_rate: number | null
}

export interface Verification {
  id: string
  verdict: 'APPLICABLE' | 'CONTRADICTED' | 'REQUIRES_REVALIDATION'
  explanation: {
    evaluated_preconditions: Array<{
      key: string
      state: string
      reason: string | null
      evidence_refs: string[]
      architecture_event_refs: string[]
    }>
    decision_reason: string
    valid_time: string
    known_at: string
    policy_version: string
  }
}

export interface Investigation {
  id: string
  project_id: string
  incident_id: string
  component_id: string
  status: string
  report: {
    summary: string
    ai_status: string
    memory_status: string
    hypotheses: Array<{ title: string; rationale: string; evidence_ids: string[] }>
    recommended_checks: string[]
    remediations: Array<{ id: string; title: string; strategy: string }>
    verification: Array<{ verification_id: string | null; remediation_id: string; verdict: Verification['verdict']; explanation: Record<string, unknown> }>
    verification_status?: 'completed_with_verdict' | 'skipped_no_candidate' | 'skipped_simulation' | 'unavailable'
    mode?: 'simulation' | 'production'
    data_classification?: string
    scenario_key?: string
    simulation_notice?: string
    timeline: Array<{ type: string; at: string; description: string }>
    provenance: { evidence_ids: string[]; telemetry_refs?: string[]; architecture_event_ids: string[]; component_id: string; environment: string; region: string | null }
    lead_findings?: {
      status: string
      root_cause_claims: Array<{ claim: string; explanation: string; evidence_ids: string[]; telemetry_refs: string[]; support_status: string }>
      proposed_remediation?: string | null
      proposed_remediation_evidence_ids?: string[]
    }
    challenger?: {
      blind_investigation: { status: string; assessment?: string | null; alternative_hypothesis?: { claim: string; explanation: string; supporting_evidence_ids: string[]; contradicting_evidence_ids: string[]; support_status: string } | null }
      falsification: { status: string; summary?: string | null; alternative_survives?: boolean; unsupported_claims?: Array<{ claim_index?: number | null; subject: string; explanation: string; evidence_ids: string[]; decision_status?: string }>; contradictions?: Array<{ claim_index?: number | null; subject: string; explanation: string; evidence_ids: string[]; decision_status?: string }>; missing_critical_evidence?: Array<{ claim_index?: number | null; subject: string; explanation: string; evidence_ids: string[]; decision_status?: string }> }
    }
    disagreements?: Array<{ kind: string; claim?: string; subject?: string; explanation?: string; evidence_ids?: string[] }>
    arbitration?: { outcome: string; human_triage_required: boolean; reason_codes: string[]; validated_evidence_ids: string[]; rejected_evidence_ids: string[]; method: string; remediation_verification_is_independent: boolean }
    architecture_context?: { status: string; mode: string; valid_time: string | null; known_at: string | null; reason?: string | null }
  }
  created_at: string
}

export interface SimulationScenario {
  scenario_key: string
  title: string
  project_id: string
}

export interface ComponentTelemetry {
  scope: { component_id: string; service_name: string; environment: string; region: string | null; start: string; end: string }
  grafana?: { status: string; dashboard_url?: string; data_source: string }
  sources: {
    otlp?: { status: string; traces: unknown[]; metrics: unknown[]; logs: unknown[]; errors?: string[] }
    prometheus: { status: string; metrics: Array<{ name: string; status?: string; result?: unknown[]; value?: number; unit?: string }>; errors?: string[] }
    tempo: { status: string; traces: unknown[]; errors?: string[] }
    loki: { status: string; streams: unknown[]; errors?: string[] }
  }
}

export interface TelemetryServiceDiscovery {
  project_id: string
  start: string
  end: string
  status: 'connected_with_data' | 'connected_empty' | 'synthetic_with_data' | 'synthetic_empty'
  services: Array<{
    component_id: string
    project_id: string
    service_name: string
    environment: string
    region: string | null
    counts: { traces: number; metrics: number; logs: number }
    latest_observed_at: string
    classification?: 'synthetic_lab'
  }>
}

interface TokenResponse {
  access_token: string
}

const configuredApiBase = import.meta.env.VITE_API_BASE_URL
const API_BASE = configuredApiBase === '__SAME_ORIGIN__' ? '' : (configuredApiBase || 'http://localhost:8000').replace(/\/$/, '')

export async function apiRequest<T>(path: string, token?: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  if (token) headers.set('Authorization', `Bearer ${token}`)
  let response: Response
  try {
    response = await fetch(`${API_BASE}${path}`, { ...init, headers })
  } catch {
    throw new Error(`Cannot reach TraceLens API at ${API_BASE}. Check that the backend is running.`)
  }
  if (!response.ok) {
    let detail = `Request failed (${response.status})`
    const contentType = response.headers.get('content-type') ?? ''
    if ([502, 503, 504].includes(response.status) && !contentType.includes('application/json')) {
      detail = `TraceLens backend is temporarily unavailable (HTTP ${response.status}). Check BACKEND_ORIGIN and the Railway backend health.`
    }
    try {
      const body = await response.json() as { detail?: string }
      if (body.detail) detail = body.detail
    } catch { /* Keep the HTTP status when the response has no JSON body. */ }
    throw new Error(detail)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export async function login(organizationSlug: string, email: string, password: string): Promise<string> {
  const token = await apiRequest<TokenResponse>('/api/v1/auth/login', undefined, {
    method: 'POST', body: JSON.stringify({ organization_slug: organizationSlug, email, password }),
  })
  return token.access_token
}

export async function registerOrganization(
  organizationName: string, organizationSlug: string, email: string, password: string,
): Promise<void> {
  await apiRequest<Organization>('/api/v1/auth/register', undefined, {
    method: 'POST',
    body: JSON.stringify({ organization_name: organizationName, organization_slug: organizationSlug, email, password }),
  })
}

export function searchRemediations(
  token: string, projectId: string, component: ComponentRecord, query: string,
): Promise<Remediation[]> {
  const params = new URLSearchParams({
    project_id: projectId,
    component_id: component.id,
    environment: component.environment,
    q: query,
  })
  if (component.region) params.set('region', component.region)
  return apiRequest(`/api/v1/remediations/search?${params}`, token)
}

export function verifyRemediation(
  token: string, remediationId: string, component: ComponentRecord,
): Promise<Verification> {
  return apiRequest('/api/v1/verification', token, {
    method: 'POST',
    body: JSON.stringify({
      remediation_id: remediationId,
      component_id: component.id,
      environment: component.environment,
      region: component.region,
    }),
  })
}

export function investigateIncident(token: string, incidentId: string, component: ComponentRecord, query: string): Promise<Investigation> {
  return apiRequest(`/api/v1/incidents/${incidentId}/investigations`, token, {
    method: 'POST',
    body: JSON.stringify({ component_id: component.id, environment: component.environment,
      region: component.region, query }),
  })
}

export function getComponentTelemetry(
  token: string, component: ComponentRecord, start?: string, end?: string,
): Promise<ComponentTelemetry> {
  const params = new URLSearchParams()
  if (start) params.set('start', start)
  if (end) params.set('end', end)
  return apiRequest(`/api/v1/telemetry/components/${component.id}${params.size ? `?${params}` : ''}`, token)
}

export function getProjectTelemetryServices(
  token: string, projectId: string, start?: string, end?: string, synthetic = false,
): Promise<TelemetryServiceDiscovery> {
  const params = new URLSearchParams()
  if (start) params.set('start', start)
  if (end) params.set('end', end)
  const kind = synthetic ? 'synthetic-services' : 'services'
  return apiRequest(`/api/v1/projects/${projectId}/telemetry/${kind}${params.size ? `?${params}` : ''}`, token)
}
