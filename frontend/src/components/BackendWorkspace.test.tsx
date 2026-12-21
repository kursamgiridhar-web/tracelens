import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { BackendWorkspace } from './BackendWorkspace'

const project = { id: 'project-1', organization_id: 'org-1', name: 'Commerce', slug: 'commerce' }
const service = { id: 'component-1', project_id: project.id, external_id: 'svc:orders-api', name: 'orders-api', kind: 'service', environment: 'production', region: 'us-east-1' }
const incident = { id: 'incident-1', project_id: project.id, title: 'Connection exhaustion', description: 'Too many open connections', status: 'open', occurred_at: '2026-12-16T12:00:00Z' }
function response(body: unknown, status = 200) { return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }) }

describe('authenticated TraceLens workflow', () => {
  afterEach(() => { cleanup(); sessionStorage.clear(); vi.unstubAllGlobals() })

  it('renders a newly created follow-up immediately without reloading the workspace', async () => {
    const followup = {
      id: 'followup-1', project_id: project.id, incident_id: incident.id,
      title: 'Review connection capacity', description: 'Check limits after the incident',
      status: 'open', assignee_id: null, created_by: 'user-1', due_at: null,
      created_at: '2026-12-16T12:05:00Z', updated_at: '2026-12-16T12:05:00Z',
    }
    let resolveFollowupList!: () => void
    const followupListLoaded = new Promise<void>(resolve => { resolveFollowupList = resolve })
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input))
      if (url.pathname.endsWith('/auth/me')) return response({ id: 'user-1', organization_id: 'org-1', email: 'sre@example.com', role: 'admin' })
      if (url.pathname.endsWith('/organizations/me')) return response({ id: 'org-1', name: 'Commerce SRE', slug: 'commerce-sre' })
      if (url.pathname.endsWith('/projects')) return response([project])
      if (url.pathname.endsWith('/components')) return response([service])
      if (url.pathname.endsWith('/incidents')) return response([incident])
      if (url.pathname.endsWith('/evidence') || url.pathname.endsWith('/outcomes') || url.pathname.endsWith('/alerts') || url.pathname.endsWith('/simulations/scenarios')) return response([])
      if (url.pathname.endsWith('/follow-ups') && init?.method === 'POST') return response(followup, 201)
      if (url.pathname.endsWith('/follow-ups')) {
        resolveFollowupList()
        return response([])
      }
      throw new Error(`Unexpected ${init?.method ?? 'GET'} ${url.pathname}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    sessionStorage.setItem('tracelens.session.v1', JSON.stringify({
      token: 'session-token', organizationSlug: 'commerce-sre', email: 'sre@example.com',
    }))

    render(<BackendWorkspace />)
    await screen.findByText('Commerce SRE')
    await act(async () => { await followupListLoaded })
    fireEvent.click(screen.getByRole('button', { name: 'Follow-ups' }))
    fireEvent.change(screen.getAllByRole('combobox').find(select =>
      select.querySelector('option[value="incident-1"]'))!, { target: { value: incident.id } })
    fireEvent.change(screen.getByPlaceholderText('Action item'), { target: { value: followup.title } })
    fireEvent.change(screen.getByPlaceholderText('Details / acceptance criteria'), { target: { value: followup.description } })
    fireEvent.click(screen.getByRole('button', { name: 'Create follow-up' }))

    expect(await screen.findByLabelText('Update Review connection capacity status')).toBeTruthy()
    expect(screen.getByText('Review connection capacity')).toBeTruthy()
  })

  it('labels immediate and saved synthetic reports as simulations, never production verdicts', async () => {
    const report = {
      summary: 'Synthetic scenario report.', ai_status: 'evidence_only', memory_status: 'simulation_isolated',
      mode: 'simulation', data_classification: 'synthetic', scenario_key: 'scenario-one',
      simulation_notice: 'Synthetic simulation result; not a production incident verdict.',
      hypotheses: [], recommended_checks: [], remediations: [], verification: [],
      verification_status: 'skipped_simulation', timeline: [],
      provenance: { evidence_ids: ['sim:scenario-one:record'], telemetry_refs: [], architecture_event_ids: [], component_id: service.id, environment: 'production', region: 'us-east-1' },
      lead_findings: { status: 'evidence_only', root_cause_claims: [{ claim: 'Synthetic lead claim', explanation: 'Fixture evidence.', evidence_ids: ['sim:scenario-one:record'], telemetry_refs: [], support_status: 'supported' }] },
      challenger: { blind_investigation: { status: 'unavailable', alternative_hypothesis: null }, falsification: { status: 'unavailable' } },
      disagreements: [], arbitration: { outcome: 'abstain_human_triage', human_triage_required: true, reason_codes: [], validated_evidence_ids: [], rejected_evidence_ids: [], method: 'deterministic_evidence_thresholds_no_majority_vote', remediation_verification_is_independent: true },
    }
    const simulationProject = { ...project, id: 'simulation-project' }
    const simulationService = { ...service, id: 'simulation-component', project_id: simulationProject.id }
    const simulationIncident = { ...incident, id: 'simulation-incident', project_id: simulationProject.id, title: 'Synthetic connection scenario' }
    const scenario = { scenario_key: 'scenario-one', title: 'Synthetic scenario', project_id: simulationProject.id }
    const saved = { id: 'simulation-run', project_id: simulationProject.id, incident_id: simulationIncident.id, component_id: simulationService.id, status: 'completed', report, created_at: '2026-12-16T12:01:00Z' }
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input))
      if (url.pathname.endsWith('/auth/me')) return response({ id: 'user-1', organization_id: 'org-1', email: 'sre@example.com', role: 'admin' })
      if (url.pathname.endsWith('/organizations/me')) return response({ id: 'org-1', name: 'Commerce SRE', slug: 'commerce-sre' })
      if (url.pathname.endsWith('/projects')) return response([simulationProject])
      if (url.pathname.endsWith('/components')) return response([simulationService])
      if (url.pathname.endsWith('/incidents')) return response([simulationIncident])
      if (url.pathname.endsWith('/simulations/scenarios')) return response([scenario])
      if (url.pathname.endsWith('/outcomes') || url.pathname.endsWith('/evidence') || url.pathname.endsWith('/alerts') || url.pathname.endsWith('/follow-ups')) return response([])
      if (url.pathname.endsWith('/simulations/investigations') && init?.method === 'POST') return response(saved, 201)
      if (url.pathname.endsWith(`/incidents/${simulationIncident.id}/investigations`)) return response([saved])
      throw new Error(`Unexpected ${init?.method ?? 'GET'} ${url.pathname}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    sessionStorage.setItem('tracelens.session.v1', JSON.stringify({ token: 'session-token', organizationSlug: 'commerce-sre', email: 'sre@example.com' }))
    render(<BackendWorkspace />)
    await screen.findByText('Commerce SRE')
    fireEvent.click(screen.getByRole('button', { name: /Incidents/ }))
    fireEvent.click(await screen.findByRole('button', { name: 'Run synthetic simulation' }))
    expect(await screen.findByText(/SIMULATION · SYNTHETIC · NOT A PRODUCTION VERDICT/)).toBeTruthy()
    expect(screen.getByText(/Verification skipped in simulation mode; no deterministic production checks were performed/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Investigations/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Load investigation history' }))
    expect(await screen.findByText('SIMULATION · SYNTHETIC')).toBeTruthy()
    expect(screen.getByText(/Simulation arbitration: abstain human triage/)).toBeTruthy()
  })

  it('loads tenant data, navigates pages, and renders deterministic investigation results from the API', async () => {
    const report = { summary: 'The current service architecture contradicts the historical direct connection assumption.', ai_status: 'evidence_only', memory_status: 'local_only', hypotheses: [{ title: 'Connection mode changed', rationale: 'PgBouncer is now in the request path.', evidence_ids: ['evidence-1'] }], recommended_checks: ['Inspect pooler transaction settings.'], remediations: [], verification: [{ verification_id: 'verify-1', remediation_id: 'remediation-1', verdict: 'CONTRADICTED', explanation: { decision_reason: 'fresh_authoritative_violation', evaluated_preconditions: [{ key: 'direct PostgreSQL connectivity', state: 'violated', reason: 'current architecture uses PgBouncer', evidence_refs: ['evidence-1'], architecture_event_refs: ['event-1'] }] } }], timeline: [], provenance: { evidence_ids: ['evidence-1'], architecture_event_ids: ['event-1'], component_id: service.id, environment: 'production', region: 'us-east-1' }, lead_findings: { status: 'model_generated', root_cause_claims: [{ claim: 'Pool exhaustion followed the deployment.', explanation: 'The deployment changed connection behavior.', evidence_ids: ['evidence-1'], telemetry_refs: [], support_status: 'supported' }], proposed_remediation: 'Restore pool limits.', proposed_remediation_evidence_ids: ['evidence-1'] }, challenger: { blind_investigation: { status: 'completed', assessment: 'An independent review found a competing explanation.', alternative_hypothesis: { claim: 'A configuration rollout exhausted the pool.', explanation: 'The rollout changed max connections.', supporting_evidence_ids: ['evidence-2'], contradicting_evidence_ids: [], support_status: 'strong_independent_support' } }, falsification: { status: 'completed', summary: 'The alternative is supported.', alternative_survives: true, unsupported_claims: [], contradictions: [], missing_critical_evidence: [] } }, disagreements: [{ kind: 'independent_alternative', claim: 'A configuration rollout exhausted the pool.', evidence_ids: ['evidence-2'] }], arbitration: { outcome: 'contested_human_triage', human_triage_required: true, reason_codes: ['evidence_backed_disagreement'], validated_evidence_ids: ['evidence-1', 'evidence-2'], rejected_evidence_ids: [], method: 'deterministic_evidence_thresholds_no_majority_vote', remediation_verification_is_independent: true } }
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input))
      if (url.pathname.endsWith('/auth/login')) return response({ access_token: 'session-token' })
      if (url.pathname.endsWith('/auth/me')) return response({ id: 'user-1', organization_id: 'org-1', email: 'sre@example.com', role: 'admin' })
      if (url.pathname.endsWith('/organizations/me')) return response({ id: 'org-1', name: 'Commerce SRE', slug: 'commerce-sre' })
      if (url.pathname.endsWith('/projects')) return response([project])
      if (url.pathname.endsWith('/components')) return response([service])
      if (url.pathname.endsWith('/incidents')) return response([incident])
      if (url.pathname.endsWith('/evidence') || url.pathname.endsWith('/outcomes') || url.pathname.endsWith('/alerts') || url.pathname.endsWith('/simulations/scenarios') || url.pathname.endsWith('/follow-ups') || url.pathname.endsWith('/simulations/scenarios')) return response([])
      if (url.pathname.endsWith('/investigation-jobs')) return init?.method === 'POST'
        ? response({ id: 'job-1', status: 'queued' }, 202)
        : response({ status: 'completed', investigation_id: 'run-1' })
      if (url.pathname.includes('/investigation-jobs/')) return response({ status: 'completed', investigation_id: 'run-1' })
      if (url.pathname.endsWith('/investigations/run-1')) return response({ id: 'run-1', project_id: project.id, incident_id: incident.id, component_id: service.id, status: 'completed', report, created_at: '2026-12-16T12:01:00Z' })
      throw new Error(`Unexpected ${init?.method ?? 'GET'} ${url.pathname}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    render(<BackendWorkspace />)
    fireEvent.change(screen.getByLabelText('Organization slug'), { target: { value: 'commerce-sre' } })
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'sre@example.com' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'test-password-long-enough' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await screen.findByText('Commerce SRE')
    expect(await screen.findByText('Connection exhaustion')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Incidents/ }))
    await screen.findByText('Too many open connections')
    fireEvent.click(screen.getByRole('button', { name: 'Run AI investigation' }))
    await screen.findByText(/current service architecture contradicts/)
    expect(screen.getByText('CONTRADICTED')).toBeTruthy()
    expect(screen.getByText(/PgBouncer is now in the request path/)).toBeTruthy()
    expect(screen.getByText('Pool exhaustion followed the deployment.')).toBeTruthy()
    expect(screen.getByText(/An independent review found a competing explanation/)).toBeTruthy()
    expect(screen.getAllByText(/A configuration rollout exhausted the pool/).length).toBeGreaterThan(0)
    expect(screen.getByText(/Arbitration: contested human triage/)).toBeTruthy()
    expect(screen.getAllByText(/event-1/).length).toBeGreaterThan(0)
    const call = fetchMock.mock.calls.find(([input]) => String(input).includes('/investigation-jobs'))
    expect(call?.[1]?.method).toBe('POST')
    expect(new Headers(call?.[1]?.headers).get('Authorization')).toBe('Bearer session-token')
    fireEvent.click(screen.getByRole('button', { name: 'Experience memory' }))
    expect(screen.getByRole('heading', { level: 1, name: 'Experience memory' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Architecture' }))
    expect(screen.getByRole('heading', { level: 1, name: 'Architecture' })).toBeTruthy()
    for (const page of [
      'Overview', 'Incidents', 'Alerts', 'Follow-ups', 'Services', 'Architecture',
      'Evidence', 'Telemetry', 'Investigations', 'Experience memory', 'Post-mortems',
      'Reports', 'Team & settings',
    ]) {
      fireEvent.click(screen.getByRole('button', { name: new RegExp(`^${page}`) }))
      expect(screen.getByRole('heading', { level: 1, name: page })).toBeTruthy()
    }
    fireEvent.click(screen.getByRole('button', { name: 'Search workspace' }))
    const search = screen.getByRole('textbox', { name: 'Search incidents and services' })
    fireEvent.change(search, { target: { value: 'Connection exhaustion' } })
    fireEvent.click(screen.getByRole('button', { name: /Connection exhaustion.*Incident/ }))
    expect(screen.getByRole('heading', { level: 1, name: 'Incidents' })).toBeTruthy()
  })

  it('shows project-scoped Lab telemetry separately from verified provider discovery', async () => {
    const provider = { project_id: project.id, start: '2026-12-18T10:00:00Z', end: '2026-12-18T11:00:00Z', status: 'connected_empty', services: [] }
    const synthetic = { project_id: project.id, start: provider.start, end: provider.end, status: 'synthetic_with_data', services: [{
      component_id: service.id, project_id: project.id, service_name: service.external_id,
      environment: service.environment, region: service.region, classification: 'synthetic_lab',
      counts: { traces: 2, metrics: 3, logs: 1 }, latest_observed_at: provider.end,
    }] }
    const componentTelemetry = {
      scope: { component_id: service.id, service_name: service.external_id, environment: service.environment,
        region: service.region, start: provider.start, end: provider.end },
      sources: {
        prometheus: { status: 'unavailable', metrics: [] },
        tempo: { status: 'unavailable', traces: [] },
        loki: { status: 'unavailable', streams: [] },
      },
    }
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input))
      if (url.pathname.endsWith('/auth/me')) return response({ id: 'user-1', organization_id: 'org-1', email: 'sre@example.com', role: 'admin' })
      if (url.pathname.endsWith('/organizations/me')) return response({ id: 'org-1', name: 'Commerce SRE', slug: 'commerce-sre' })
      if (url.pathname.endsWith('/projects')) return response([project])
      if (url.pathname.endsWith('/components')) return response([service])
      if (url.pathname.endsWith('/incidents')) return response([incident])
      if (url.pathname.endsWith('/evidence') || url.pathname.endsWith('/outcomes') || url.pathname.endsWith('/alerts') || url.pathname.endsWith('/simulations/scenarios') || url.pathname.endsWith('/follow-ups')) return response([])
      if (url.pathname.endsWith('/telemetry/services')) return response(provider)
      if (url.pathname.endsWith('/telemetry/synthetic-services')) return response(synthetic)
      if (url.pathname.endsWith(`/telemetry/components/${service.id}`)) return response(componentTelemetry)
      throw new Error(`Unexpected GET ${url.pathname}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    sessionStorage.setItem('tracelens.session.v1', JSON.stringify({ token: 'session-token', organizationSlug: 'commerce-sre', email: 'sre@example.com' }))
    render(<BackendWorkspace />)
    await screen.findByText('Commerce SRE')
    fireEvent.click(screen.getByRole('button', { name: /Telemetry/ }))
    fireEvent.change(screen.getByLabelText('Telemetry time window'), { target: { value: '15m' } })
    fireEvent.click(screen.getByRole('button', { name: 'Discover and query telemetry' }))
    expect(await screen.findByText('SYNTHETIC LAB · NOT PROVIDER EVIDENCE')).toBeTruthy()
    expect(screen.getByText('2 traces')).toBeTruthy()
    expect(screen.getByText(/Verified provider telemetry · connected empty/)).toBeTruthy()
    const telemetryRequests = fetchMock.mock.calls.map(([input]) => new URL(String(input)))
      .filter(url => url.pathname.includes('/telemetry/'))
    expect(telemetryRequests.length).toBe(3)
    expect(telemetryRequests.every(url => url.searchParams.has('start') && url.searchParams.has('end'))).toBe(true)
  })

  it('shows immutable memory history and explicit correction retention state', async () => {
    const outcome = { id:'outcome-1', incident_id:incident.id, component_id:service.id,
      root_cause:'Pool pressure', remediation:'Bound the pool', outcome:'Requests recovered',
      lessons:'Check saturation', memory_status:'retained', memory_error:null,
      current_approved_memory_version:2, memory_scope:'project', retention_status:'succeeded',
      confirmed_at:'2026-12-18T10:00:00Z' }
    const versions = [
      { outcome_id:outcome.id, memory_version:2, is_current:true, review_status:'approved',
        snapshot:{root_cause:'Confirmed pool pressure'}, source_investigation_run_id:null,
        source_correction_proposal_id:'proposal-1', actor_user_id:'admin-1',
        change_reason:'Follow-up confirmed the pool limit.', created_at:'2026-12-18T11:00:00Z',
        retention_status:'retry_wait', retention_error_code:'provider_error',
        can_request_critique:true, can_submit_correction:true, can_review_correction:true },
      { outcome_id:outcome.id, memory_version:1, is_current:false, review_status:'superseded',
        snapshot:{root_cause:'Initial pool hypothesis'}, source_investigation_run_id:null,
        source_correction_proposal_id:null, actor_user_id:'admin-1', change_reason:'Initial confirmed outcome',
        created_at:'2026-12-18T10:00:00Z', retention_status:'succeeded', retention_error_code:null,
        can_request_critique:true, can_submit_correction:true, can_review_correction:true },
    ]
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input))
      if (url.pathname.endsWith('/auth/me')) return response({ id:'user-1', organization_id:'org-1', email:'sre@example.com', role:'admin' })
      if (url.pathname.endsWith('/organizations/me')) return response({ id:'org-1', name:'Commerce SRE', slug:'commerce-sre' })
      if (url.pathname.endsWith('/projects')) return response([project])
      if (url.pathname.endsWith('/components')) return response([service])
      if (url.pathname.endsWith('/incidents')) return response([incident])
      if (url.pathname.endsWith('/outcomes')) return response([outcome])
      if (url.pathname.endsWith('/versions')) return response(versions)
      if (url.pathname.endsWith('/critiques') || url.pathname.endsWith('/correction-proposals')) return response([])
      if (url.pathname.endsWith('/evidence') || url.pathname.endsWith('/alerts') || url.pathname.endsWith('/simulations/scenarios') || url.pathname.endsWith('/follow-ups')) return response([])
      throw new Error(`Unexpected GET ${url.pathname}`)
    })
    vi.stubGlobal('fetch', fetchMock)
    sessionStorage.setItem('tracelens.session.v1', JSON.stringify({ token:'session-token', organizationSlug:'commerce-sre', email:'sre@example.com' }))
    render(<BackendWorkspace />)
    await screen.findByText('Commerce SRE')
    fireEvent.click(screen.getByRole('button', { name:'Experience memory' }))
    fireEvent.click(screen.getByRole('button', { name:'Review versions' }))
    expect(await screen.findByText(/Version 2 · current · approved/)).toBeTruthy()
    expect(screen.getByText(/Hindsight retention: retry_wait/)).toBeTruthy()
    expect(screen.getByText(/Version 1 · superseded/)).toBeTruthy()
  })
})
