import { FormEvent, useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { Activity, AlertTriangle, Bell, Boxes, Brain, CheckCircle2, FileText, Gauge, Network, Radio, Settings, ShieldCheck, Siren, Users, Search, X, Clock3, Workflow, ScrollText } from 'lucide-react'
import { apiRequest, getComponentTelemetry, getProjectTelemetryServices, login, registerOrganization, type ComponentRecord, type ComponentTelemetry, type Incident, type Investigation, type Organization, type Project, type SimulationScenario, type TelemetryServiceDiscovery } from '@/lib/api'
import { ArchitectureDependencyGraph, IncidentTrendChart, InvestigationTimeline, MemoryRecallFlow, StatusBadge, TelemetryMetricList, TelemetrySignalSamples } from '@/components/WorkspaceVisuals'
import { RemediationEffectivenessPanel } from '@/components/RemediationEffectivenessPanel'

type Session = { token: string; organizationSlug: string; email: string }
type Page = 'Overview' | 'Incidents' | 'Alerts' | 'Follow-ups' | 'Services' | 'Architecture' | 'Evidence' | 'Telemetry' | 'Investigations' | 'Experience memory' | 'Post-mortems' | 'Reports' | 'Team & settings'
type Evidence = { id: string; component_id: string | null; incident_id: string | null; provider: string; source_ref: string; evidence_type: string; payload: Record<string, unknown>; observed_at: string; authority: string; source_kind: string; verified_at: string | null; environment: string | null; region: string | null; source_metadata: Record<string, unknown> }
type Outcome = { id: string; incident_id: string; component_id: string; root_cause: string; remediation: string; outcome: string; lessons: string; memory_status: string; memory_error: string | null; confirmed_at: string; current_approved_memory_version?: number | null; memory_scope?: 'project'|'organization'; retention_status?: string | null }
type MemoryVersion = { memory_version:number; is_current:boolean; review_status:string; snapshot:Record<string,unknown>; source_investigation_run_id:string|null; source_correction_proposal_id:string|null; change_reason:string; created_at:string; retention_status:string|null; retention_error_code:string|null; can_request_critique:boolean; can_submit_correction:boolean; can_review_correction:boolean }
type MemoryCritique = { id:string; memory_version:number; status:'completed'|'unavailable'; deterministic_checks:Array<{code:string;status:string;detail:string;source_references:string[]}>; llm_summary:string|null; llm_findings:Array<{category:string;severity:string;statement:string;source_references:string[];uncertainty:string}>; failure_code:string|null; created_at:string }
type MemoryProposal = { id:string; outcome_id:string; base_version:number; proposed_snapshot:Record<string,unknown>; change_set:Record<string,{before:unknown;after:unknown}>; change_reason:string; status:'pending_review'|'approved'|'rejected'|'stale'; reviewed_by:string|null; decision_reason:string|null; resulting_version:number|null; retention_status:string|null; retention_error_code:string|null; can_review_correction:boolean }
type AlertRecord = { id: string; incident_id: string | null; component_id: string; external_id: string; title: string; description: string; severity: string; status: string; occurrence_count: number; provider: string; last_seen_at: string }
type FollowUpRecord = { id: string; incident_id: string; title: string; description: string; status: string; due_at: string | null; assignee_id: string | null }
type ArchEvent = { id: string; component_id: string; event_kind: string; attribute_path: string | null; value: unknown; valid_from: string; note: string | null; evidence_id: string }
type ArchitectureState = { environment: string; region: string | null; valid_time: string; known_at: string; attributes: Record<string, unknown>; dependencies: string[]; conflicts: Record<string,string[]>; event_ids: string[]; identity: string | null }
type Memory = { id: string; text: string }
type Profile = { id: string; organization_id: string; email: string; role: string }
type Verify = { verdict: string; explanation: { decision_reason: string; evaluated_preconditions: Array<{key:string;state:string;reason:string|null;evidence_refs:string[];architecture_event_refs:string[]}>; valid_time:string; known_at:string; policy_version:string } }
const SESSION_KEY = 'tracelens.session.v1'
const NAV: Array<{ name: Page; icon: typeof Activity }> = [
  { name: 'Overview', icon: Gauge }, { name: 'Incidents', icon: Siren }, { name: 'Alerts', icon: Bell },
  { name: 'Follow-ups', icon: CheckCircle2 }, { name: 'Services', icon: Boxes }, { name: 'Architecture', icon: Network },
  { name: 'Evidence', icon: ShieldCheck }, { name: 'Telemetry', icon: Radio }, { name: 'Investigations', icon: Workflow },
  { name: 'Experience memory', icon: Brain }, { name: 'Post-mortems', icon: FileText },
  { name: 'Reports', icon: ScrollText }, { name: 'Team & settings', icon: Users },
]
function storedSession(): Session | null { try { const raw = sessionStorage.getItem(SESSION_KEY); return raw ? JSON.parse(raw) as Session : null } catch { return null } }
function date(value?: string) { return value ? new Date(value).toLocaleString() : '—' }
function AppCard({children, className=''}:{children:ReactNode;className?:string}) { return <section className={`tl-card ${className}`}>{children}</section> }

export function BackendWorkspace() {
  const [session, setSession] = useState<Session | null>(storedSession)
  const [org, setOrg] = useState<Organization | null>(null)
  const [profile, setProfile] = useState<Profile | null>(null)
  const [projects, setProjects] = useState<Project[]>([])
  const [components, setComponents] = useState<ComponentRecord[]>([])
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [evidence, setEvidence] = useState<Evidence[]>([])
  const [outcomes, setOutcomes] = useState<Outcome[]>([])
  const [page, setPage] = useState<Page>('Overview')
  const [projectId, setProjectId] = useState('')
  const [componentId, setComponentId] = useState('')
  const [incidentId, setIncidentId] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [registerMode, setRegisterMode] = useState(false)
  const [investigation, setInvestigation] = useState<Investigation | null>(null)
  const [telemetry, setTelemetry] = useState<ComponentTelemetry | null>(null)
  const [providerServices, setProviderServices] = useState<TelemetryServiceDiscovery | null>(null)
  const [syntheticServices, setSyntheticServices] = useState<TelemetryServiceDiscovery | null>(null)
  const [telemetryWindow, setTelemetryWindow] = useState('1h')
  const [events, setEvents] = useState<ArchEvent[]>([])
  const [architectureState, setArchitectureState] = useState<ArchitectureState | null>(null)
  const [memories, setMemories] = useState<Memory[]>([])
  const [memoryStatus, setMemoryStatus] = useState('not queried')
  const [query, setQuery] = useState('connection pool')
  const [verdicts, setVerdicts] = useState<Record<string, Verify>>({})
  const [remediations, setRemediations] = useState<Array<{id:string;title:string;strategy:string}>>([])
  const [showNewComponent, setShowNewComponent] = useState(false)
  const [globalSearch, setGlobalSearch] = useState('')
  const [evidenceFilter, setEvidenceFilter] = useState('')
  const [searchOpen, setSearchOpen] = useState(false)
  const [investigations, setInvestigations] = useState<Investigation[]>([])
  const [simulationScenarios, setSimulationScenarios] = useState<SimulationScenario[]>([])
  const [alerts, setAlerts] = useState<AlertRecord[]>([])
  const [followups, setFollowups] = useState<FollowUpRecord[]>([])
  const [newIngestKey, setNewIngestKey] = useState('')
  const [workspaceLoaded, setWorkspaceLoaded] = useState(false)

  const activeProject = projects.find(x => x.id === projectId)
  const activeSimulation = simulationScenarios.find(scenario => scenario.project_id === projectId)
  const projectComponents = useMemo(() => components.filter(x => x.project_id === projectId), [components, projectId])
  const activeComponent = components.find(x => x.id === componentId)
  const projectIncidents = useMemo(() => incidents.filter(x => x.project_id === projectId), [incidents, projectId])
  const selectedIncident = incidents.find(x => x.id === incidentId)
  const projectIncidentIds = new Set(incidents.filter(x => x.project_id === projectId).map(x => x.id))
  const projectEvidence = evidence.filter(x => x.component_id
    ? projectComponents.some(c => c.id === x.component_id)
    : Boolean(x.incident_id && projectIncidentIds.has(x.incident_id)))
  const visibleEvidence = projectEvidence.filter(item =>
    `${item.provider} ${item.source_ref} ${item.evidence_type} ${item.authority}`
      .toLowerCase().includes(evidenceFilter.trim().toLowerCase()))

  const refresh = useCallback(async (token: string, quiet = false) => {
    if (!quiet) setBusy(true)
    setError('')
    try {
      const [nextOrg, nextProfile, nextProjects, nextComponents, nextIncidents, nextEvidence, nextOutcomes, nextSimulationScenarios] = await Promise.all([
        apiRequest<Organization>('/api/v1/organizations/me', token), apiRequest<Profile>('/api/v1/auth/me', token), apiRequest<Project[]>('/api/v1/projects', token),
        apiRequest<ComponentRecord[]>('/api/v1/components', token), apiRequest<Incident[]>('/api/v1/incidents', token),
        apiRequest<Evidence[]>('/api/v1/evidence', token), apiRequest<Outcome[]>('/api/v1/outcomes', token),
        apiRequest<SimulationScenario[]>('/api/v1/simulations/scenarios', token),
      ])
      setOrg(nextOrg); setProfile(nextProfile); setProjects(nextProjects); setComponents(nextComponents); setIncidents(nextIncidents); setEvidence(nextEvidence); setOutcomes(nextOutcomes); setSimulationScenarios(nextSimulationScenarios)
      setProjectId(current => nextProjects.some(x => x.id === current) ? current : nextProjects[0]?.id ?? '')
      setComponentId(current => nextComponents.some(x => x.id === current) ? current : nextComponents[0]?.id ?? '')
      setIncidentId(current => nextIncidents.some(x => x.id === current) ? current : nextIncidents[0]?.id ?? '')
    } catch (e) { setError(e instanceof Error ? e.message : 'Workspace could not be loaded') }
    finally { setWorkspaceLoaded(true); if (!quiet) setBusy(false) }
  }, [])
  useEffect(() => { if (session) void refresh(session.token) }, [session, refresh])
  useEffect(() => { if (!session) return; const timer = window.setInterval(() => void refresh(session.token, true), 30_000); return () => window.clearInterval(timer) }, [session, refresh])
  useEffect(() => { document.documentElement.scrollTop = 0; document.body.scrollTop = 0 }, [page])
  useEffect(() => {
    if (!session || !projectId) { setAlerts([]); setFollowups([]); return }
    let active = true
    const params = `?project_id=${encodeURIComponent(projectId)}`
    Promise.all([
      apiRequest<AlertRecord[]>(`/api/v1/alerts${params}`, session.token),
      apiRequest<FollowUpRecord[]>(`/api/v1/follow-ups${params}`, session.token),
    ]).then(([nextAlerts, nextFollowups]) => { if (active) { setAlerts(nextAlerts); setFollowups(nextFollowups) } })
      .catch(e => { if (active) setError(e instanceof Error ? e.message : 'Project workflows could not be loaded') })
    return () => { active = false }
  }, [session, projectId])
  useEffect(() => { setInvestigation(null); setTelemetry(null); setProviderServices(null); setSyntheticServices(null); setEvents([]); setArchitectureState(null); setVerdicts({}); setRemediations([]) }, [componentId, incidentId, projectId])
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); setSearchOpen(true) }
      if (event.key === 'Escape') setSearchOpen(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  async function loadInvestigations() {
    if (!session) return
    setBusy(true); setError('')
    try {
      const [runs, scenarios] = await Promise.all([
        Promise.all(projectIncidents.map(i => apiRequest<Investigation[]>(`/api/v1/incidents/${i.id}/investigations`, session.token))),
        apiRequest<SimulationScenario[]>('/api/v1/simulations/scenarios', session.token),
      ])
      setSimulationScenarios(scenarios)
      setInvestigations(runs.flat().sort((a,b)=>new Date(b.created_at).getTime()-new Date(a.created_at).getTime()))
    } catch (e) { setError(e instanceof Error ? e.message : 'Investigation history could not be loaded') }
    finally { setBusy(false) }
  }

  async function runSimulation(scenario: SimulationScenario) {
    if (!session) return
    setBusy(true); setError(''); setNotice('')
    try {
      const result = await apiRequest<Investigation>('/api/v1/simulations/investigations', session.token, {
        method: 'POST', body: JSON.stringify({ scenario_key: scenario.scenario_key }),
      })
      setInvestigation(result)
      setInvestigations(current => [result, ...current.filter(item => item.id !== result.id)])
      setProjectId(scenario.project_id); setIncidentId(result.incident_id); setPage('Incidents')
      setNotice('Synthetic simulation completed. This is not a production incident verdict.')
    } catch (e) { setError(e instanceof Error ? e.message : 'Simulation could not be completed') }
    finally { setBusy(false) }
  }

  async function submitAuth(e: FormEvent<HTMLFormElement>) {
    e.preventDefault(); const fd = new FormData(e.currentTarget); setBusy(true); setError('')
    const slug = String(fd.get('organization_slug') ?? '').trim(), email = String(fd.get('email') ?? '').trim(), password = String(fd.get('password') ?? '')
    try {
      if (registerMode) await registerOrganization(String(fd.get('organization_name') ?? '').trim(), slug, email, password)
      const token = await login(slug, email, password); const next = { token, organizationSlug: slug, email }
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(next)); setSession(next); setNotice('Signed in successfully.')
    } catch (e) { setError(e instanceof Error ? e.message : 'Authentication failed') } finally { setBusy(false) }
  }
  function signOut() { sessionStorage.removeItem(SESSION_KEY); setSession(null); setOrg(null); setProjects([]); setComponents([]); setIncidents([]); setEvidence([]); setOutcomes([]); setWorkspaceLoaded(false); setNotice('') }
  async function formPost<T>(e: FormEvent<HTMLFormElement>, path: string, body: (fd: FormData) => unknown, success: string, after?: (result:T)=>void) {
    e.preventDefault(); if (!session) return; const form = e.currentTarget; setBusy(true); setError(''); setNotice('')
    try { const result = await apiRequest<T>(path, session.token, { method: 'POST', body: JSON.stringify(body(new FormData(form))) }); after?.(result); form.reset(); await refresh(session.token, true); setNotice(success) }
    catch (e) { setError(e instanceof Error ? e.message : 'Request failed') } finally { setBusy(false) }
  }
  async function investigate(incident = selectedIncident, component = activeComponent) {
    if (!session || !incident || !component) return; setBusy(true); setError(''); setInvestigation(null)
    try {
      const job = await apiRequest<{id:string;status:string}>(`/api/v1/incidents/${incident.id}/investigation-jobs`, session.token, { method:'POST', body:JSON.stringify({component_id:component.id,environment:component.environment,region:component.region,query}) })
      setNotice(`Investigation queued for ${component.name}.`)
      for (let attempt=0; attempt<180; attempt++) {
        if (attempt>0) await new Promise(resolve=>window.setTimeout(resolve, 1000))
        const current = await apiRequest<{status:string;investigation_id:string|null;error:string|null}>(`/api/v1/investigation-jobs/${job.id}`,session.token)
        if (current.status==='completed' && current.investigation_id) {
          const result = await apiRequest<Investigation>(`/api/v1/investigations/${current.investigation_id}`,session.token)
          setInvestigation(result); setPage('Incidents'); setIncidentId(incident.id); setNotice(`Investigation completed for ${component.name}.`); return
        }
        if (current.status==='failed') throw new Error(current.error||'Investigation failed after retries')
      }
      throw new Error('Investigation is still running. Check the Investigations page shortly.')
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Investigation failed') } finally { setBusy(false) }
  }
  async function updateAlert(alert: AlertRecord, action: 'acknowledge'|'resolve'|'reopen') {
    if (!session) return
    try { const updated=await apiRequest<AlertRecord>(`/api/v1/alerts/${alert.id}/${action}`,session.token,{method:'POST'}); setAlerts(items=>items.map(item=>item.id===updated.id?updated:item)); setNotice(`Alert ${action}d.`) }
    catch(e) { setError(e instanceof Error?e.message:'Alert update failed') }
  }
  async function updateFollowup(item: FollowUpRecord, status: string) {
    if (!session) return
    try { const updated=await apiRequest<FollowUpRecord>(`/api/v1/follow-ups/${item.id}`,session.token,{method:'PATCH',body:JSON.stringify({status})}); setFollowups(items=>items.map(row=>row.id===updated.id?updated:row)) }
    catch(e) { setError(e instanceof Error?e.message:'Follow-up update failed') }
  }
  async function loadArchitecture(component = activeComponent) {
    if (!session || !component) return
    setBusy(true); setError('')
    try {
      const query = `environment=${encodeURIComponent(component.environment)}${component.region ? `&region=${encodeURIComponent(component.region)}` : ''}`
      const [nextEvents, state] = await Promise.all([
        apiRequest<ArchEvent[]>(`/api/v1/architecture/components/${component.id}/events?${query}`, session.token),
        apiRequest<ArchitectureState>(`/api/v1/architecture/components/${component.id}/state?${query}`, session.token),
      ])
      setEvents(nextEvents)
      setArchitectureState(state)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Architecture history could not be loaded')
    } finally {
      setBusy(false)
    }
  }
  async function loadTelemetry() {
    if (!session || !activeComponent || !activeProject) return
    setBusy(true); setError('')
    try {
      const end = new Date()
      const windowSize = Number.parseInt(telemetryWindow, 10)
      const start = new Date(end.getTime() - windowSize * (telemetryWindow.endsWith('m') ? 60_000 : 3_600_000))
      const [componentData, providers, synthetic] = await Promise.all([
        getComponentTelemetry(session.token, activeComponent, start.toISOString(), end.toISOString()),
        getProjectTelemetryServices(session.token, activeProject.id, start.toISOString(), end.toISOString()),
        getProjectTelemetryServices(session.token, activeProject.id, start.toISOString(), end.toISOString(), true),
      ])
      setTelemetry(componentData); setProviderServices(providers); setSyntheticServices(synthetic)
    } catch(e) { setError(e instanceof Error ? e.message : 'Telemetry unavailable') }
    finally { setBusy(false) }
  }
  async function retrieve() { if (!session || !activeComponent || !activeProject) return; setBusy(true); setError(''); try { const q = new URLSearchParams({project_id:activeProject.id,component_id:activeComponent.id,environment:activeComponent.environment,q:query}); if(activeComponent.region) q.set('region',activeComponent.region); setRemediations(await apiRequest(`/api/v1/remediations/search?${q}`,session.token)) } catch(e) { setError(e instanceof Error ? e.message : 'History retrieval failed') } finally { setBusy(false) } }
  async function verify(id: string) { if (!session || !activeComponent) return; setBusy(true); setError(''); try { const v = await apiRequest<Verify>('/api/v1/verification',session.token,{method:'POST',body:JSON.stringify({remediation_id:id,component_id:activeComponent.id,environment:activeComponent.environment,region:activeComponent.region})}); setVerdicts(old=>({...old,[id]:v})) } catch(e) { setError(e instanceof Error ? e.message : 'Verification failed') } finally { setBusy(false) } }
  async function recall() { if (!session || !activeProject) return; setBusy(true); setError(''); try { const data=await apiRequest<{status:string;memories:Memory[]}>('/api/v1/memory/recall',session.token,{method:'POST',body:JSON.stringify({query,project_id:activeProject.id})}); setMemories(data.memories);setMemoryStatus(data.status) } catch(e) {setError(e instanceof Error?e.message:'Recall failed')} finally {setBusy(false)} }

  if (!session) return <main className="tl-auth"><div className="tl-auth-brand"><span className="tl-mark"><Activity size={20}/></span><div><b>TraceLens</b><small>Architecture-aware SRE</small></div></div><section className="tl-auth-card"><div className="eyebrow">TRACE LENS 2.0 · SECURE WORKSPACE</div><h1>{registerMode ? 'Create your workspace' : 'Welcome back'}</h1><p>Investigate incidents with the architecture and evidence they depend on.</p><form onSubmit={submitAuth} className="tl-form">{registerMode&&<label>Organization name<input name="organization_name" required minLength={2}/></label>}<label>Organization slug<input name="organization_slug" required pattern="[a-z0-9]+(?:-[a-z0-9]+)*" placeholder="acme-platform"/></label><label>Email<input name="email" type="email" required autoComplete="email"/></label><label>Password<input name="password" type="password" required minLength={registerMode?12:1} autoComplete={registerMode?'new-password':'current-password'}/></label><button className="tl-primary" disabled={busy}>{busy?'Connecting…':registerMode?'Create organization':'Sign in'}</button></form><button className="tl-link" onClick={()=>setRegisterMode(x=>!x)}>{registerMode?'Already registered? Sign in':'Create an organization'}</button>{error&&<div className="tl-error" role="alert">{error}</div>}</section></main>

  const openCount = projectIncidents.filter(i=>i.status!=='resolved').length
  const searchTerm = globalSearch.trim().toLowerCase()
  const searchIncidents = searchTerm ? projectIncidents.filter(i=>`${i.title} ${i.description}`.toLowerCase().includes(searchTerm)).slice(0,4) : []
  const searchServices = searchTerm ? projectComponents.filter(c=>`${c.name} ${c.external_id}`.toLowerCase().includes(searchTerm)).slice(0,4) : []
  const incidentTrend = Array.from({length:7},(_,index)=>{
    const day = new Date(); day.setHours(0,0,0,0); day.setDate(day.getDate()-(6-index))
    const count = projectIncidents.filter(i=>{const created=new Date(i.occurred_at);return created.getFullYear()===day.getFullYear()&&created.getMonth()===day.getMonth()&&created.getDate()===day.getDate()}).length
    return {label:day.toLocaleDateString(undefined,{weekday:'short'}),count}
  })
  if (session && !workspaceLoaded) return <main className="tl-auth"><section className="tl-workspace-skeleton" aria-label="Loading workspace" aria-busy="true"><div className="tl-skeleton-line wide"/><div className="tl-skeleton-line"/><div className="tl-skeleton-grid"><i/><i/><i/><i/></div><div className="tl-skeleton-panel"/><span className="tl-loading">Loading your organization workspace…</span></section></main>
  return <div className="tl-shell"><aside className="tl-sidebar"><div className="tl-brand"><span className="tl-mark"><Activity size={18}/></span><div><b>TraceLens</b><small>AI SRE workspace</small></div></div><label className="tl-project-select">PROJECT<select value={projectId} onChange={e=>setProjectId(e.target.value)}><option value="">Select project</option>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select></label><nav className="tl-nav">{NAV.map(({name,icon:Icon})=><button key={name} className={page===name?'active':''} onClick={()=>setPage(name)}><Icon size={16}/><span>{name}</span>{name==='Incidents'&&openCount>0&&<i>{openCount}</i>}</button>)}</nav><div className="tl-sidebar-foot"><div className="tl-provider"><span className="tl-live-dot"/> API connected <small>{components.length} services · {openCount} open incidents</small></div><button className="tl-user" onClick={()=>setPage('Team & settings')}><span className="tl-avatar">{session.email.slice(0,2).toUpperCase()}</span><span><b>{session.email}</b><small>{org?.name??session.organizationSlug}</small></span><Settings size={15}/></button></div></aside>
  <main className="tl-main"><header className="tl-header"><div><span className="eyebrow">{org?.name??session.organizationSlug} / {activeProject?.name??'No project selected'}</span><h1>{page}</h1></div><div className="tl-header-right"><button className={`tl-global-search ${searchOpen?'expanded':''}`} aria-label="Search workspace" onClick={()=>setSearchOpen(true)}><Search size={15}/><kbd>⌘ K</kbd></button><span className="tl-mode">{telemetry?.sources.prometheus.status==='synthetic'?'SYNTHETIC TELEMETRY': 'DATA SOURCES'}</span><button className="tl-header-refresh" onClick={()=>void refresh(session.token,true)} aria-label="Refresh workspace">Refresh</button><button className="tl-header-signout" title="Sign out" onClick={signOut}>Sign out</button></div></header>
  {searchOpen&&<div className="tl-search-layer" onMouseDown={e=>{if(e.target===e.currentTarget)setSearchOpen(false)}}><section className="tl-search-popover" role="dialog" aria-label="Workspace search"><div className="tl-search-title"><b>Search workspace</b><button aria-label="Close search" onClick={()=>setSearchOpen(false)}><X size={15}/></button></div><input autoFocus value={globalSearch} onChange={e=>setGlobalSearch(e.target.value)} placeholder="Search incidents and services" aria-label="Search incidents and services"/><div className="tl-search-results">{searchIncidents.map(i=><button key={i.id} onClick={()=>{setIncidentId(i.id);setPage('Incidents');setSearchOpen(false)}}><Siren size={14}/><span><b>{i.title}</b><small>Incident · {i.status}</small></span></button>)}{searchServices.map(c=><button key={c.id} onClick={()=>{setComponentId(c.id);setPage('Services');setSearchOpen(false)}}><Boxes size={14}/><span><b>{c.name}</b><small>Service · {c.environment}</small></span></button>)}{searchTerm&&!searchIncidents.length&&!searchServices.length&&<div className="tl-search-empty">No matching incidents or services in this project.</div>}{!searchTerm&&<div className="tl-search-empty">Search persisted project incidents and services. Press Esc to close.</div>}</div></section></div>}
  {(busy||error||notice)&&<div className="tl-feedback">{busy&&<div className="tl-loading" role="status">Working…</div>}{notice&&<div className="tl-notice" role="status">{notice}</div>}{error&&<div className="tl-error" role="alert">{error}</div>}</div>}
  {activeProject&&page==='Experience memory'&&<MemoryRecallFlow query={query} status={memoryStatus} returnedCount={memories.length}/>}
  {!activeProject&&<AppCard><h2>Create a project to begin</h2><form className="tl-inline-form" onSubmit={e=>void formPost(e,'/api/v1/projects',fd=>({name:fd.get('name'),slug:fd.get('slug')}),'Project created.')}><input name="name" required placeholder="Project name"/><input name="slug" required pattern="[a-z0-9]+(?:-[a-z0-9]+)*" placeholder="project-slug"/><button disabled={busy}>Create project</button></form></AppCard>}
  {activeProject&&page==='Overview'&&<>
    <div className="tl-welcome"><div><span className="eyebrow">YOUR PROJECT AT A GLANCE</span><h2>What needs attention?</h2><p>See open incidents, the services you have registered, and confirmed operational learning. Service registration is not a live health check.</p></div><button className="tl-primary" onClick={()=>setPage('Incidents')}>Review incidents <span>→</span></button></div>
    <div className="tl-stat-grid">
      <Stat label="Open incidents" value={String(openCount)} icon={<Siren/>}/>
      <Stat label="Registered services" value={String(projectComponents.length)} icon={<Boxes/>}/>
      <Stat label="Evidence records" value={String(projectEvidence.length)} icon={<ShieldCheck/>}/>
      <Stat label="Confirmed outcomes" value={String(outcomes.length)} icon={<Brain/>}/>
    </div>
    <div className="tl-two-col tl-overview-grid">
      <AppCard className="tl-trend-card"><CardHead title="Incidents created · last 7 days"/><div className="tl-chart-summary"><b>{projectIncidents.length}</b><span>recorded in this project</span><span className="tl-chart-legend"><i/> Incidents</span></div><IncidentTrendChart points={incidentTrend}/><small className="tl-chart-note">Counts use incident occurrence timestamps; no telemetry volume is inferred.</small></AppCard>
      <AppCard><CardHead title="Service inventory" action="View services" onClick={()=>setPage('Services')}/>{projectComponents.slice(0,6).map(c=><button className="tl-list-row" key={c.id} onClick={()=>{setComponentId(c.id);setPage('Services')}}><span className="tl-service-icon"><Activity size={15}/></span><span><b>{c.name}</b><small>{c.kind} · {c.environment}{c.region?` · ${c.region}`:''}</small></span><StatusBadge value="registered"/></button>)}{!projectComponents.length&&<Empty text="No services are registered yet. Add a service to begin tracking its architecture."/>}</AppCard>
    </div>
    <div className="tl-two-col">
      <AppCard><CardHead title="Incidents needing attention" action="View all incidents" onClick={()=>setPage('Incidents')}/>{projectIncidents.filter(i=>i.status!=='resolved').slice(0,5).map(i=><button className="tl-list-row" key={i.id} onClick={()=>{setIncidentId(i.id);setPage('Incidents')}}><span className="tl-warning"><AlertTriangle size={16}/></span><span><b>{i.title}</b><small>{i.status} · reported {date(i.occurred_at)}</small></span><em>›</em></button>)}{!openCount&&<Empty text="No unresolved incidents in this project."/>}</AppCard>
      <AppCard><CardHead title="Confirmed learning" action="Explore experience memory" onClick={()=>setPage('Experience memory')}/><div className="tl-insight-number">{outcomes.length}</div><p className="tl-muted">Engineer-confirmed outcomes available for future incident recall.</p><div className="tl-memory-source"><Brain size={15}/><span>{outcomes.filter(x=>x.memory_status==='retained').length} retained by Hindsight · {outcomes.filter(x=>x.memory_status!=='retained').length} stored locally or awaiting retry</span></div></AppCard>
    </div>
    <AppCard><CardHead title="Recent recorded architecture events" action="Inspect architecture" onClick={()=>setPage('Architecture')}/><p className="tl-muted">These events are loaded for the selected service and show recorded changes—not a live topology scan.</p><div className="tl-actions"><label className="tl-label">Service<select aria-label="Service for architecture events" value={componentId} onChange={e=>setComponentId(e.target.value)}>{projectComponents.map(c=><option key={c.id} value={c.id}>{c.name}</option>)}</select></label><button className="tl-secondary" onClick={()=>{setPage('Architecture');void loadArchitecture()}} disabled={!activeComponent}>Load architecture history</button></div>{events.slice(0,4).map(ev=><div className="tl-event" key={ev.id}><Network size={15}/><span><b>{ev.event_kind.replaceAll('_',' ')}</b><small>{ev.attribute_path??'dependency'} · {String(ev.value??'')} · {date(ev.valid_from)}</small></span></div>)}{!events.length&&<Empty text="Choose a service and load its recorded architecture history to see changes and their evidence references."/>}</AppCard>
    <div className="tl-overview-footer"><span><Clock3 size={14}/> Workspace records refresh every 30 seconds</span><button className="tl-link" onClick={()=>{setPage('Investigations');void loadInvestigations()}}>Review investigation activity →</button></div>
  </>}
  {activeProject&&page==='Incidents'&&<><div className="tl-section-intro"><div><h2>Incident response</h2><p>Create an incident, attach evidence, run investigation, then confirm its outcome.</p></div></div><AppCard><h3>Record an incident</h3><form className="tl-form-grid" onSubmit={e=>void formPost<Incident>(e,'/api/v1/incidents',fd=>({project_id:projectId,title:fd.get('title'),description:fd.get('description')}),'Incident created.',r=>setIncidentId(r.id))}><input name="title" required placeholder="Incident title"/><input name="description" placeholder="Impact and symptoms"/><button disabled={busy}>{busy?'Saving…':'Create incident'}</button></form></AppCard><div className="tl-two-col tl-incident-layout"><AppCard><CardHead title="Incidents"/><div className="tl-list">{projectIncidents.map(i=><button className={`tl-list-row ${incidentId===i.id?'selected':''}`} key={i.id} onClick={()=>setIncidentId(i.id)}><span className={i.status==='resolved'?'tl-check':'tl-warning'}>{i.status==='resolved'?<CheckCircle2 size={16}/>:<AlertTriangle size={16}/>}</span><span><b>{i.title}</b><small>{i.status} · {date(i.occurred_at)}</small></span></button>)}{!projectIncidents.length&&<Empty text="Create an incident to start an investigation."/>}</div></AppCard><div className="tl-stack">{selectedIncident?<><AppCard><div className="tl-detail-heading"><div><span className="eyebrow">{selectedIncident.status.toUpperCase()}</span><h2>{selectedIncident.title}</h2><p>{selectedIncident.description||'No description provided.'}</p></div></div><label className="tl-label">Impacted service<select value={componentId} onChange={e=>setComponentId(e.target.value)}><option value="">Choose service</option>{projectComponents.map(c=><option key={c.id} value={c.id}>{c.name} · {c.environment}</option>)}</select></label><div className="tl-actions">{activeSimulation?<button className="tl-primary" disabled={busy} onClick={()=>void runSimulation(activeSimulation)}>{busy?'Running simulation…':'Run synthetic simulation'}</button>:<button className="tl-primary" disabled={busy||!activeComponent} aria-busy={busy} onClick={()=>void investigate()}>{busy?<><span className="tl-spinner"/> Investigating…</>:'Run AI investigation'}</button>}<button className="tl-secondary" disabled={busy||!activeComponent} onClick={()=>void retrieve()}>{busy?'Retrieving…':'Retrieve historical remediations'}</button></div>{remediations.map(r=><div className="tl-remediation" key={r.id}><div><b>{r.title}</b><p>{r.strategy}</p></div><button className="tl-secondary" disabled={busy} onClick={()=>void verify(r.id)}>Verify against current architecture</button>{verdicts[r.id]&&<VerificationView verification={verdicts[r.id]}/>}</div>)}</AppCard><EvidenceForm session={session} incident={selectedIncident} component={activeComponent} busy={busy} onDone={()=>void refresh(session.token,true)}/>{selectedIncident.status!=='resolved'&&<ResolveForm session={session} incident={selectedIncident} component={activeComponent} busy={busy} onDone={()=>void refresh(session.token,true)}/ >}{investigation&&investigation.incident_id===selectedIncident.id&&<InvestigationView data={investigation}/>}</>:<AppCard><Empty text="Select an incident from the list or create one above."/></AppCard>}</div></div></>}
  {activeProject&&page==='Alerts'&&<><div className="tl-section-intro"><div><h2>Alert ingestion & correlation</h2><p>Authenticated alert events are persisted, deduplicated by provider ID and correlated by service fingerprint into incidents.</p></div></div><AppCard><CardHead title="Create provider ingest key"/><form className="tl-inline-form" onSubmit={e=>void formPost<{ingest_key:string}>(e,'/api/v1/alert-ingest-keys',fd=>({project_id:projectId,name:fd.get('name')}),'Ingest key created.',r=>setNewIngestKey(r.ingest_key))}><input name="name" required minLength={2} placeholder="prometheus-alertmanager"/><button disabled={busy}>Generate key</button></form>{newIngestKey&&<div className="tl-callout"><ShieldCheck size={15}/>Copy this key now; it is only returned once. <code>{newIngestKey}</code><button className="tl-link" onClick={()=>void navigator.clipboard?.writeText(newIngestKey)}>Copy key</button></div>}<p className="tl-muted">For Alertmanager, POST webhook JSON to <code>/api/v1/alerts/alertmanager</code> with this value as a Bearer token. Alert labels must identify a registered service as <code>service.name</code>, <code>service_name</code>, <code>service</code>, or <code>app</code>; firing groups create or correlate incidents and resolved notifications close matching alerts. Normalized integrations may also POST to <code>/api/v1/alerts/ingest</code>.</p></AppCard><AppCard><CardHead title={`${alerts.filter(a=>a.status!=='resolved').length} active alerts`}/>{alerts.map(alert=><div className="tl-alert-row" key={alert.id}><span className="tl-warning"><Bell size={15}/></span><div className="tl-alert-copy"><b>{alert.title}</b><small>{alert.severity} · {alert.status} · {alert.provider} · {alert.occurrence_count} occurrence(s) · last seen {date(alert.last_seen_at)}</small><small>{alert.description||'No description supplied'} · {projectComponents.find(c=>c.id===alert.component_id)?.name??'Service'}</small></div>{alert.incident_id&&<button className="tl-link" onClick={()=>{setIncidentId(alert.incident_id!);setPage('Incidents')}}>Open incident</button>}{alert.status==='active'&&<button className="tl-secondary" onClick={()=>void updateAlert(alert,'acknowledge')}>Acknowledge</button>}{alert.status!=='resolved'&&<button className="tl-secondary" onClick={()=>void updateAlert(alert,'resolve')}>Resolve alert</button>}</div>)}{!alerts.length&&<Empty text="No ingested alerts for this project. Generate a provider key and send an alert to begin."/>}</AppCard></>}
  {activeProject&&page==='Follow-ups'&&<>
    <div className="tl-section-intro"><div><h2>Follow-up work</h2><p>Track actions agreed after an incident. Changing a status updates the project record; it does not change production systems.</p></div></div>
    <div className="tl-workflow-summary">
      {['open','in_progress','done','cancelled'].map(status=><div key={status}><b>{followups.filter(item=>item.status===status).length}</b><span>{status.replace('_',' ')}</span></div>)}
    </div>
    <AppCard><h3>Create a follow-up action</h3><form className="tl-form-grid" onSubmit={e=>void formPost<FollowUpRecord>(e,'/api/v1/follow-ups',fd=>({incident_id:fd.get('incident_id'),title:fd.get('title'),description:fd.get('description'),due_at:fd.get('due_at')?new Date(String(fd.get('due_at'))).toISOString():null}),'Follow-up created.',created=>setFollowups(items=>[created,...items.filter(item=>item.id!==created.id)]))}>
      <label><span>Related incident</span><select name="incident_id" required defaultValue=""><option value="" disabled>Select an incident</option>{projectIncidents.map(i=><option key={i.id} value={i.id}>{i.title}</option>)}</select></label>
      <label><span>Action to complete</span><input name="title" required minLength={2} placeholder="Action item"/></label>
      <label><span>Details or acceptance criteria</span><input name="description" placeholder="Details / acceptance criteria"/></label>
      <label><span>Due date (optional)</span><input name="due_at" type="datetime-local"/></label>
      <button className="tl-primary" disabled={busy||!projectIncidents.length}>Create follow-up</button>
    </form>{!projectIncidents.length&&<p className="tl-visual-empty">Create an incident before adding follow-up work.</p>}</AppCard>
    <AppCard><CardHead title="Tracked work" /><p className="tl-muted">Items are scoped to this project. Use each status menu to record progress.</p>
      {followups.map(item=><div className="tl-alert-row" key={item.id}><CheckCircle2 size={18}/><div className="tl-alert-copy"><b>{item.title}</b><small>{incidents.find(i=>i.id===item.incident_id)?.title??'Incident'} · {item.due_at?`due ${date(item.due_at)} · `:''}<StatusBadge value={item.status}/></small><small>{item.description||'No additional details.'}</small></div><label className="tl-followup-status"><span className="sr-only">Update {item.title} status</span><select aria-label={`Update ${item.title} status`} value={item.status} onChange={e=>void updateFollowup(item,e.target.value)}>{['open','in_progress','done','cancelled'].map(status=><option key={status} value={status}>{status.replace('_',' ')}</option>)}</select></label></div>)}
      {!followups.length&&<Empty text="No follow-up actions yet. Create one above to track work linked to an incident."/>}
    </AppCard>
  </>}
  {activeProject&&(page==='Services'||page==='Architecture')&&<>
    <div className="tl-section-intro"><div><h2>{page==='Architecture'?'Architecture history':'Service architecture'}</h2><p>Temporal state and dependency edges are reconstructed from recorded architecture events.</p></div><div className="tl-actions">{page==='Services'&&<button className="tl-primary" onClick={()=>setShowNewComponent(x=>!x)}>Add service</button>}<button className="tl-secondary" onClick={()=>void loadArchitecture()} disabled={!activeComponent||busy}>Refresh architecture</button></div></div>
    {showNewComponent&&<AppCard><form className="tl-form-grid" onSubmit={e=>void formPost<ComponentRecord>(e,'/api/v1/components',fd=>({project_id:projectId,external_id:fd.get('external_id'),name:fd.get('name'),kind:fd.get('kind'),environment:fd.get('environment')||'production',region:fd.get('region')||null,attributes:{}}),'Service added.',r=>{setComponentId(r.id);setShowNewComponent(false)})}><input name="name" required placeholder="Service name"/><input name="external_id" required placeholder="orders-api"/><input name="kind" required placeholder="api / worker / database"/><input name="environment" defaultValue="production"/><input name="region" placeholder="Region (optional)"/><button disabled={busy}>Save service</button></form></AppCard>}
    <div className="tl-two-col"><AppCard><CardHead title="Services"/>{projectComponents.map(c=><button className={`tl-list-row ${componentId===c.id?'selected':''}`} key={c.id} onClick={()=>setComponentId(c.id)}><span className="tl-service-icon"><Activity size={15}/></span><span><b>{c.name}</b><small>{c.external_id} · {c.kind} · {c.environment}</small></span><em>›</em></button>)}{!projectComponents.length&&<Empty text="Register a service to begin architecture tracking."/>}</AppCard>
      <AppCard>{activeComponent?<><CardHead title={activeComponent.name} action="Load current state & history" onClick={()=>void loadArchitecture()}/><p className="tl-muted">Identity {activeComponent.external_id} · {activeComponent.environment}{activeComponent.region?` / ${activeComponent.region}`:''}</p>
        {architectureState&&<><h4>Recorded dependencies</h4><ArchitectureDependencyGraph service={activeComponent} dependencies={architectureState.dependencies} components={projectComponents} onSelect={id=>{const target=projectComponents.find(component=>component.id===id);if(target){setComponentId(target.id);void loadArchitecture(target)}}}/><p className="tl-architecture-scope">State valid at {date(architectureState.valid_time)} · known at {date(architectureState.known_at)} · environment {architectureState.environment}{architectureState.region?` · ${architectureState.region}`:''}</p><h4>Current recorded attributes</h4>{Object.entries(architectureState.attributes).map(([key,value])=><div className="tl-attribute" key={key}><code>{key}</code><b>{JSON.stringify(value)}</b></div>)}{Object.keys(architectureState.conflicts).length>0&&<div className="tl-error"><b>Conflicting architecture evidence</b><p>More than one recorded value exists for: {Object.keys(architectureState.conflicts).join(', ')}. Review event provenance before relying on this state.</p></div>}</>}
        <h4>Append-only architecture history</h4><div className="tl-event-list">{events.map(ev=><div className="tl-event" key={ev.id}><Network size={15}/><span><b>{ev.event_kind.replaceAll('_',' ')}{ev.attribute_path?`: ${ev.attribute_path}`:''}</b><small>{String(ev.value??'dependency change')} · valid {date(ev.valid_from)}</small><small>Event {ev.id} · evidence {ev.evidence_id}</small>{ev.note&&<small>{ev.note}</small>}</span></div>)}{!events.length&&<Empty text="Load the architecture event history. Events include validity time and evidence provenance."/>}</div>
      </>:<Empty text="Choose a service to inspect its current dependency map and timeline."/>}</AppCard>
    </div>
  </>}
  {activeProject&&page==='Evidence'&&<><div className="tl-section-intro"><div><h2>Evidence and source records</h2><p>Evidence supports investigations. User-submitted notes remain unverified; trusted adapters alone can assign provider authority.</p></div></div><EvidenceForm session={session} incident={selectedIncident} component={activeComponent} busy={busy} onDone={()=>void refresh(session.token,true)}/><AppCard><div className="tl-card-head"><div><h3>{visibleEvidence.length} matching records</h3><p className="tl-muted">Payloads are preserved for review; authority labels describe how each record entered the system.</p></div><label className="tl-evidence-filter"><span>Filter evidence</span><input value={evidenceFilter} onChange={e=>setEvidenceFilter(e.target.value)} placeholder="Source, reference, or type"/></label></div>{visibleEvidence.map(ev=><div className="tl-evidence-row" key={ev.id}><span className={`authority-pill ${ev.source_metadata?.provider_connected===false||String(ev.source_metadata?.classification??'').startsWith('synthetic_')?'synthetic':ev.authority}`} title={ev.source_metadata?.provider_connected===false||String(ev.source_metadata?.classification??'').startsWith('synthetic_')?'Synthetic fixture; no provider connection':`Source authority: ${ev.authority}`}>{ev.source_metadata?.provider_connected===false||String(ev.source_metadata?.classification??'').startsWith('synthetic_')?'synthetic fixture':ev.authority.replaceAll('_',' ')}</span><div><b>{ev.evidence_type.replaceAll('_',' ')}</b><small>{ev.provider} · {ev.source_ref} · observed {date(ev.observed_at)}</small><small>Service {components.find(c=>c.id===ev.component_id)?.name??'unscoped'} · {ev.environment??'environment unknown'} · {ev.source_kind.replaceAll('_',' ')}{ev.verified_at?` · verified ${date(ev.verified_at)}`:''}</small><details><summary>Inspect original payload</summary><pre>{JSON.stringify(ev.payload,null,2)}</pre></details></div></div>)}{!visibleEvidence.length&&<Empty text={projectEvidence.length?'No evidence matches that filter. Clear the search to see all records.':'No evidence records yet. Add a human note above or connect a trusted provider.'}/>}</AppCard></>}
  {activeProject&&page==='Telemetry'&&<><div className="tl-section-intro"><div><h2>Service telemetry</h2><p>Discover project services and query a selected service for the chosen time window. Synthetic Lab observations remain separate from verified provider evidence.</p></div><div className="tl-actions"><label className="tl-label"><span>Service</span><select aria-label="Telemetry service" value={componentId} onChange={e=>setComponentId(e.target.value)}>{projectComponents.map(c=><option key={c.id} value={c.id}>{c.name} · {c.environment}</option>)}</select></label><label className="tl-label"><span>Time window</span><select aria-label="Telemetry time window" value={telemetryWindow} onChange={e=>setTelemetryWindow(e.target.value)}><option value="15m">Last 15 minutes</option><option value="1h">Last hour</option><option value="6h">Last 6 hours</option></select></label></div></div><AppCard><div className="tl-card-head"><div><h3>Project-scoped discovery</h3><p className="tl-muted">Provider discovery contains only trusted connected evidence. Lab discovery is labelled synthetic and cannot support production conclusions.</p></div><button className="tl-primary" disabled={busy||!activeComponent} aria-busy={busy} onClick={()=>void loadTelemetry()}>{busy?'Querying…':'Discover and query telemetry'}</button></div>{!activeComponent&&<Empty text="Register or select a service before querying telemetry."/>}{providerServices&&<section aria-label="Verified provider telemetry"><h4>Verified provider telemetry · {providerServices.status.replaceAll('_',' ')}</h4>{providerServices.services.map(service=><div className="tl-outcome-row" key={service.component_id}><Radio size={16}/><div><b>{service.service_name} · {service.environment}{service.region?` · ${service.region}`:''}</b><small>{service.counts.traces} traces · {service.counts.metrics} metric observations · {service.counts.logs} logs · latest {date(service.latest_observed_at)}</small></div><StatusBadge value="connected"/></div>)}{!providerServices.services.length&&<p className="tl-visual-empty">No verified provider telemetry was observed in this project and time window.</p>}</section>}{syntheticServices&&<section aria-label="Synthetic Lab telemetry"><h4>Synthetic Lab telemetry · {syntheticServices.status.replaceAll('_',' ')}</h4><p className="tl-simulation-badge">SYNTHETIC LAB · NOT PROVIDER EVIDENCE</p>{syntheticServices.services.map(service=><div className="tl-provider-card" key={service.component_id}><b>{service.service_name} · {service.environment}{service.region?` · ${service.region}`:''}</b><div className="tl-insight-strip"><span>{service.counts.traces} traces</span><span>{service.counts.metrics} metric observations</span><span>{service.counts.logs} logs</span></div><label>Trace observations <meter min="0" max={Math.max(1,service.counts.traces)} value={service.counts.traces}/></label><label>Metric observations <meter min="0" max={Math.max(1,service.counts.metrics)} value={service.counts.metrics}/></label><label>Log observations <meter min="0" max={Math.max(1,service.counts.logs)} value={service.counts.logs}/></label><small>Latest synthetic observation {date(service.latest_observed_at)}</small></div>)}{!syntheticServices.services.length&&<p className="tl-visual-empty">No synthetic Lab telemetry was received in this project and time window.</p>}</section>}{telemetry&&<><div className="tl-telemetry-head"><span>{telemetry.scope.service_name} · {telemetry.scope.environment}{telemetry.scope.region?` · ${telemetry.scope.region}`:''}</span><small>{date(telemetry.scope.start)} – {date(telemetry.scope.end)}</small></div>{telemetry.grafana?.dashboard_url&&<p><a className="tl-secondary" href={telemetry.grafana.dashboard_url} target="_blank" rel="noreferrer">Open scoped Grafana dashboard ↗</a></p>}<div className="tl-three-col">{Object.entries(telemetry.sources).map(([provider,source])=><div className="tl-provider-card" key={provider}><span className="eyebrow">{provider}</span><StatusBadge value={source.status}/><small>{'logs' in source?`${source.traces.length} traces · ${source.metrics.length} metrics · ${source.logs.length} logs`:'traces' in source?`${source.traces.length} traces`:'metrics' in source?`${source.metrics.length} metric series`:`${source.streams.length} log streams`}</small>{source.errors?.map(err=><small className="tl-error" key={err}>Source error: {err}</small>)}<details><summary>Inspect raw provider response</summary><pre>{JSON.stringify(source,null,2)}</pre></details></div>)}</div><h3 className="tl-subsection-title">Returned connected-source metrics</h3><TelemetryMetricList metrics={telemetry.sources.prometheus.metrics}/><TelemetrySignalSamples traces={[...telemetry.sources.tempo.traces,...(telemetry.sources.otlp?.traces??[])]} logs={[...telemetry.sources.loki.streams,...(telemetry.sources.otlp?.logs??[])]}/><p className="tl-muted">Provider status indicates the query result; empty provider responses do not count as observations.</p></>}</AppCard></>}
  {activeProject&&page==='Investigations'&&<><div className="tl-section-intro"><div><h2>Investigation reports</h2><p>Review the recorded explanation, supporting evidence, recommended checks, and deterministic Arbiter decisions. AI suggestions are advisory.</p></div><div className="tl-actions">{simulationScenarios.filter(scenario=>scenario.project_id===projectId).map(scenario=><button className="tl-secondary" key={scenario.scenario_key} disabled={busy} onClick={()=>void runSimulation(scenario)}>Run simulation: {scenario.title}</button>)}<button className="tl-primary" disabled={busy} onClick={()=>void loadInvestigations()}>{busy?'Loading reports…':'Load investigation history'}</button></div></div>{investigations.map(run=><AppCard key={run.id}><div className="tl-card-head"><div>{run.report.mode==='simulation'&&<span className="tl-simulation-badge">SIMULATION · SYNTHETIC</span>}<span className="eyebrow">Saved {date(run.created_at)}</span><h3>{incidents.find(i=>i.id===run.incident_id)?.title??'Incident investigation'}</h3></div><div className="tl-investigation-status"><StatusBadge value={run.report.ai_status}/><StatusBadge value={run.report.memory_status}/></div></div><p className="tl-investigation-summary">{run.report.summary}</p><ChallengerArbitrationView report={run.report}/><div className="tl-insight-strip"><span>{run.report.hypotheses.length} hypotheses</span><span>{run.report.provenance.evidence_ids.length} evidence references</span><span>{run.report.verification.length} deterministic checks</span></div><h4>Investigation timeline</h4><InvestigationTimeline events={run.report.timeline}/><h4>Possible explanations to review</h4>{run.report.hypotheses.map((hypothesis,index)=><div className="tl-hypothesis" key={`${hypothesis.title}-${index}`}><b>{hypothesis.title}</b><p>{hypothesis.rationale}</p><small>Evidence references: {hypothesis.evidence_ids.join(', ')||'none recorded'}</small></div>)}{!run.report.hypotheses.length&&<p className="tl-visual-empty">This report has no generated hypotheses.</p>}<h4>Arbiter checks</h4>{run.report.verification.map((v,index)=><div className={`tl-mini-verdict ${v.verdict.toLowerCase()}`} key={v.verification_id??`${v.remediation_id}-${index}`}>{v.verification_id?<StatusBadge value={v.verdict}/>:<p>Verification unavailable; no deterministic verdict was produced.</p>}<details><summary>Verification status</summary><pre>{JSON.stringify(v.explanation,null,2)}</pre></details></div>)}{!run.report.verification.length&&<p className="tl-visual-empty">{run.report.verification_status==='skipped_simulation'?'Verification skipped in simulation mode; no deterministic production checks were performed.':run.report.verification_status==='unavailable'?'Deterministic verification was unavailable; no verdict was produced.':run.report.verification_status==='skipped_no_candidate'?'Verification skipped: no remediation candidate matched this incident.':'No historical remediation checks were included in this investigation.'}</p>}<p className="tl-muted">Telemetry references: {run.report.provenance.telemetry_refs?.join(', ')||'none recorded'}</p><details><summary>Inspect complete evidence provenance</summary><p>Evidence IDs: {run.report.provenance.evidence_ids.join(', ')||'none'}<br/>Architecture event IDs: {run.report.provenance.architecture_event_ids.join(', ')||'none'}</p></details></AppCard>)}{!investigations.length&&<AppCard><Empty text="No investigation reports loaded. Load history to review saved reports, or start an investigation from an incident."/></AppCard>}</>}
  {activeProject&&page==='Experience memory'&&<><div className="tl-section-intro"><div><h2>Experience memory</h2><p>Confirmed outcomes are retained per organization. Historical memory is advisory; the Arbiter remains authoritative.</p></div></div><AppCard><form className="tl-inline-form" onSubmit={e=>{e.preventDefault();void recall()}}><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Recall similar incidents"/><button disabled={busy}>Recall from Hindsight</button></form><div className="tl-memory-status">Hindsight status: <b>{memoryStatus}</b>{memoryStatus==='not_configured'&&<span> · local confirmed outcomes remain available</span>}</div>{memories.map((m,i)=><article className="tl-memory" key={m.id||i}><Brain size={16}/><div><b>Recalled experience</b><p>{m.text}</p><small>{m.id}</small></div></article>)}{!memories.length&&<Empty text="Run recall to search Hindsight Cloud. Provider failures remain visible; local post-mortems are listed below."/>}</AppCard><MemoryCorrectionReview outcomes={outcomes} token={session.token}/><AppCard><CardHead title="Locally confirmed incident outcomes"/>{outcomes.map(o=><div className="tl-outcome-row" key={o.id}><div><b>{incidents.find(i=>i.id===o.incident_id)?.title??'Incident outcome'}</b><small>{o.root_cause}</small><small>Memory: {o.memory_status}{o.memory_error?` · ${o.memory_error}`:''}</small></div>{o.memory_status!=='retained'&&<button className="tl-secondary" onClick={()=>void apiRequest<Outcome>(`/api/v1/outcomes/${o.id}/retain`,session.token,{method:'POST'}).then(()=>refresh(session.token,true)).catch(e=>setError(String(e)))}>Retry retention</button>}</div>)}{!outcomes.length&&<Empty text="Resolved incidents become confirmed local experiences here."/>}</AppCard></>}
  {activeProject&&page==='Post-mortems'&&<><div className="tl-section-intro"><div><h2>Post-mortems</h2><p>Resolution records capture engineer-confirmed root cause, action, outcome and lessons.</p></div></div>{outcomes.map(o=>{const incident=incidents.find(item=>item.id===o.incident_id);const component=components.find(item=>item.id===o.component_id);return <AppCard key={o.id}><span className="eyebrow">CONFIRMED · {date(o.confirmed_at)}</span><h3>{incident?.title??'Resolved incident'}</h3><p><b>Root cause</b> · {o.root_cause}</p><p><b>Remediation</b> · {o.remediation}</p><p><b>Outcome</b> · {o.outcome}</p><p><b>Lessons</b> · {o.lessons||'—'}</p><span className="tl-memory-status">Hindsight: {o.memory_status}</span>{incident&&component?<RemediationEffectivenessPanel incident={incident} component={component} outcomeId={o.id} projectId={activeProject.id} confirmedRemediation={o.remediation} token={session.token} incidents={incidents.filter(item=>item.project_id===incident.project_id)} evidence={evidence}/>:<p className="tl-visual-empty">Effectiveness tracking is unavailable because the incident component context is missing.</p>}</AppCard>})}{!outcomes.length&&<AppCard><Empty text="No confirmed post-mortems. Resolve an incident from its incident workspace."/></AppCard>}</>}
  {activeProject&&page==='Reports'&&<><div className="tl-section-intro"><div><h2>Operational reports</h2><p>Project-level summaries are computed from persisted incidents, investigations and confirmed outcomes.</p></div><button className="tl-secondary" onClick={()=>void loadInvestigations()} disabled={busy}>Refresh report data</button></div><div className="tl-stat-grid"><Stat label="Incidents recorded" value={String(projectIncidents.length)} icon={<Siren/>}/><Stat label="Open incidents" value={String(openCount)} icon={<AlertTriangle/>}/><Stat label="Investigations loaded" value={String(investigations.length)} icon={<Workflow/>}/><Stat label="Confirmed outcomes" value={String(outcomes.length)} icon={<CheckCircle2/>}/></div><AppCard><CardHead title="Confirmed learning" action="View post-mortems" onClick={()=>setPage('Post-mortems')}/>{outcomes.slice(0,8).map(o=><div className="tl-outcome-row" key={o.id}><CheckCircle2 size={16}/><div><b>{incidents.find(i=>i.id===o.incident_id)?.title??'Incident outcome'}</b><small>{o.root_cause}</small></div><span className="tl-health">{o.memory_status}</span></div>)}{!outcomes.length&&<Empty text="No outcome records are available for this project."/>}</AppCard></>}
  {activeProject&&page==='Team & settings'&&<><div className="tl-section-intro"><div><h2>Workspace settings</h2><p>Organization scoped session, current project, and data boundaries.</p></div></div><AppCard><h3>{org?.name}</h3><p>Organization slug <code>{org?.slug}</code> · session user <code>{profile?.email??session.email}</code> · role <b>{profile?.role??'loading'}</b></p><p>API access is scoped to the authenticated organization. Organization administrators can review and accept operational assumptions.</p><label className="tl-label">Project<select value={projectId} onChange={e=>setProjectId(e.target.value)}>{projects.map(p=><option key={p.id} value={p.id}>{p.name} · {p.slug}</option>)}</select></label><form className="tl-inline-form" onSubmit={e=>void formPost<Project>(e,'/api/v1/projects',fd=>({name:fd.get('name'),slug:fd.get('slug')}),'Project created.')}><input name="name" required placeholder="New project name"/><input name="slug" required pattern="[a-z0-9]+(?:-[a-z0-9]+)*" placeholder="new-project"/><button disabled={busy}>Create project</button></form><div className="tl-callout"><ShieldCheck size={16}/>Remediations are advisory and read-only. Operational changes require human approval.</div></AppCard></>}
  <footer className="tl-footer"><span><i/> {telemetry?.sources.prometheus.status==='synthetic'?'Synthetic telemetry fixture':'Telemetry integration status shown per query'}</span><span>TraceLens 2.0 · Architecture-aware incident response</span></footer>
  </main></div>
}

function Stat({label,value,icon}:{label:string;value:string;icon:ReactNode}){return <AppCard className="tl-stat"><span>{icon}</span><small>{label}</small><b>{value}</b></AppCard>}

function MemoryCorrectionReview({outcomes,token}:{outcomes:Outcome[];token:string}) {
  const [selected, setSelected] = useState<Outcome|null>(null)
  const [versions, setVersions] = useState<MemoryVersion[]>([])
  const [critiques, setCritiques] = useState<MemoryCritique[]>([])
  const [proposals, setProposals] = useState<MemoryProposal[]>([])
  const [rootCause, setRootCause] = useState('')
  const [changeReason, setChangeReason] = useState('')
  const [decisionReason, setDecisionReason] = useState('Reviewed against the saved source records.')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function load(outcome:Outcome) {
    setBusy(true); setError(''); setSelected(outcome)
    try {
      const [versionRows, critiqueRows, proposalRows] = await Promise.all([
        apiRequest<MemoryVersion[]>(`/api/v1/outcomes/${outcome.id}/versions`,token),
        apiRequest<MemoryCritique[]>(`/api/v1/outcomes/${outcome.id}/critiques`,token),
        apiRequest<MemoryProposal[]>(`/api/v1/outcomes/${outcome.id}/correction-proposals`,token),
      ])
      setVersions(versionRows); setCritiques(critiqueRows); setProposals(proposalRows)
    } catch (e) { setError(e instanceof Error?e.message:'Memory history could not be loaded') }
    finally { setBusy(false) }
  }
  async function runCritique() {
    if (!selected) return
    const current=versions.find(v=>v.is_current); if (!current) return
    setBusy(true); setError('')
    try {
      await apiRequest<MemoryCritique>(`/api/v1/outcomes/${selected.id}/critiques`,token,
        {method:'POST',body:JSON.stringify({memory_version:current.memory_version})})
      await load(selected)
    } catch (e) { setError(e instanceof Error?e.message:'Memory critique failed') }
    finally { setBusy(false) }
  }
  async function submitCorrection(event:FormEvent) {
    event.preventDefault(); if (!selected) return
    const current=versions.find(v=>v.is_current); if (!current) return
    setBusy(true); setError('')
    try {
      await apiRequest<MemoryProposal>(`/api/v1/outcomes/${selected.id}/correction-proposals`,token,{
        method:'POST',body:JSON.stringify({base_version:current.memory_version,root_cause:rootCause||undefined,
          change_reason:changeReason,critique_id:critiques.find(c=>c.memory_version===current.memory_version)?.id})})
      setRootCause(''); setChangeReason(''); await load(selected)
    } catch (e) { setError(e instanceof Error?e.message:'Correction proposal failed') }
    finally { setBusy(false) }
  }
  async function decide(proposal:MemoryProposal, action:'approve'|'reject') {
    setBusy(true); setError('')
    try {
      await apiRequest<MemoryProposal>(`/api/v1/memory-correction-proposals/${proposal.id}/${action}`,token,
        {method:'POST',body:JSON.stringify({reason:decisionReason})})
      if (selected) await load(selected)
    } catch (e) { setError(e instanceof Error?e.message:'Correction review failed') }
    finally { setBusy(false) }
  }
  return <AppCard><CardHead title="Memory review and corrections"/><p className="tl-muted">Critiques are advisory. A project admin must approve a correction before it becomes the current memory version.</p>
    {outcomes.map(outcome=><div className="tl-outcome-row" key={outcome.id}><div><b>{outcome.root_cause}</b><small>Current version {outcome.current_approved_memory_version??'unknown'} · retention {outcome.retention_status??outcome.memory_status}</small></div><button className="tl-secondary" disabled={busy} onClick={()=>void load(outcome)}>Review versions</button></div>)}
    {!outcomes.length&&<Empty text="No confirmed memories are available for review."/>}
    {selected&&<div className="tl-memory-review" aria-label="Memory correction review">
      <h4>Immutable version history</h4>
      {versions.map(version=><article className="tl-memory" key={version.memory_version}><div><b>Version {version.memory_version}{version.is_current?' · current':''} · {version.review_status}</b>
        <p>{String(version.snapshot.root_cause??'No root-cause text')}</p><small>{version.change_reason} · Hindsight retention: {version.retention_status??'not recorded'}{version.retention_error_code?` (${version.retention_error_code})`:''}</small>
        <small>Investigation {version.source_investigation_run_id??'unknown'} · correction {version.source_correction_proposal_id??'initial version'}</small></div></article>)}
      {versions.some(v=>v.can_request_critique)&&<button className="tl-secondary" disabled={busy||!versions.some(v=>v.is_current)} onClick={()=>void runCritique()}>Run advisory critique on current version</button>}
      {critiques.map(critique=><article className="tl-memory" key={critique.id}><div><b>Critique for version {critique.memory_version} · {critique.status}</b>
        {critique.llm_summary&&<p>{critique.llm_summary}</p>}{critique.deterministic_checks.map((check,index)=><small key={`${check.code}-${index}`}>{check.status}: {check.detail}{check.source_references.length?` · ${check.source_references.join(', ')}`:''}</small>)}
        {critique.llm_findings.map((finding,index)=><p key={`${finding.category}-${index}`}><b>{finding.category} ({finding.severity})</b> · {finding.statement}<small>Sources: {finding.source_references.join(', ')||'none supplied'} · {finding.uncertainty}</small></p>)}
        {critique.failure_code&&<small>Model review unavailable · {critique.failure_code}. Deterministic checks remain visible.</small>}</div></article>)}
      {versions.some(v=>v.can_submit_correction)&&<form className="tl-inline-form" onSubmit={submitCorrection}><input value={rootCause} onChange={e=>setRootCause(e.target.value)} placeholder="Proposed corrected root cause (optional)"/><input value={changeReason} onChange={e=>setChangeReason(e.target.value)} required minLength={3} placeholder="Why this correction is proposed"/><button className="tl-secondary" disabled={busy||!versions.some(v=>v.is_current)}>Submit for admin review</button></form>}
      <label className="tl-label">Review reason<input value={decisionReason} onChange={e=>setDecisionReason(e.target.value)} minLength={3}/></label>
      {proposals.map(proposal=><article className="tl-memory" key={proposal.id}><div><b>Proposal from version {proposal.base_version} · {proposal.status}</b>
        <p>{String(proposal.proposed_snapshot.root_cause??'Root cause unchanged')}</p><small>{proposal.change_reason}</small>
        {Object.entries(proposal.change_set??{}).map(([field,change])=><small key={field}>{field.replaceAll('_',' ')}: {String(change.before??'—')} → {String(change.after??'—')}</small>)}
        {proposal.decision_reason&&<small>Decision: {proposal.decision_reason}</small>}
        {proposal.resulting_version&&<small>Version {proposal.resulting_version} · Hindsight retention: {proposal.retention_status??'not recorded'}{proposal.retention_error_code?` (${proposal.retention_error_code})`:''}</small>}
        {proposal.can_review_correction&&proposal.status==='pending_review'&&<div className="tl-actions"><button className="tl-primary" disabled={busy} onClick={()=>void decide(proposal,'approve')}>Approve new version</button><button className="tl-secondary" disabled={busy} onClick={()=>void decide(proposal,'reject')}>Reject proposal</button></div>}
      </div></article>)}
    </div>}
    {error&&<p role="alert" className="tl-error">{error}</p>}
  </AppCard>
}

function CardHead({title,action,onClick}:{title:string;action?:string;onClick?:()=>void}){return <div className="tl-card-head"><h3>{title}</h3>{action&&<button className="tl-link" onClick={onClick}>{action} →</button>}</div>}
function Empty({text}:{text:string}){return <div className="tl-empty">{text}</div>}
function VerificationView({verification:v}:{verification:Verify}){return <div className={`tl-verdict ${v.verdict.toLowerCase()}`}><div><ShieldCheck size={17}/><b>{v.verdict.replaceAll('_',' ')}</b><span>{v.explanation.decision_reason.replaceAll('_',' ')}</span></div><details><summary>Assumptions, evidence and decision reasoning · {v.explanation.policy_version}</summary><p>Valid time {date(v.explanation.valid_time)} · knowledge cutoff {date(v.explanation.known_at)}</p>{v.explanation.evaluated_preconditions.map(c=><div className="tl-condition" key={c.key}><b>{c.key}</b> · {c.state}<p>{c.reason??'No additional reason'}</p><small>Evidence {c.evidence_refs.join(', ')||'none'} · Architecture events {c.architecture_event_refs.join(', ')||'none'}</small></div>)}</details></div>}
function ChallengerArbitrationView({report}:{report:Investigation['report']}) {
  const leadClaims=report.lead_findings?.root_cause_claims??[]
  const blind=report.challenger?.blind_investigation
  const falsification=report.challenger?.falsification
  const arbitration=report.arbitration
  const findings=[...(falsification?.unsupported_claims??[]),...(falsification?.contradictions??[]),...(falsification?.missing_critical_evidence??[])]
  if(!report.lead_findings&&!report.challenger&&!report.arbitration)return null
  return <section aria-label="Lead and Challenger findings">
    {report.mode==='simulation'&&<div className="tl-simulation-notice" role="note"><b>Simulation · synthetic evidence</b><span>{report.simulation_notice??'Synthetic scenario data; this result is not a production incident verdict.'}</span><small>Fixture evidence is simulated and not connected-provider evidence.</small></div>}
    <h4>Lead findings</h4>
    {leadClaims.length?leadClaims.map((claim,index)=><div className="tl-hypothesis" key={`${claim.claim}-${index}`}><b>{claim.claim}</b><p>{claim.explanation}</p><small>{claim.support_status.replaceAll('_',' ')} · Evidence: {claim.evidence_ids.join(', ')||'none'} · Telemetry: {claim.telemetry_refs.join(', ')||'none'}</small></div>):<p className="tl-visual-empty">No structured Lead claims were recorded.</p>}
    {report.lead_findings?.proposed_remediation&&<p><b>Proposed remediation:</b> {report.lead_findings.proposed_remediation}<br/><small>Evidence: {report.lead_findings.proposed_remediation_evidence_ids?.join(', ')||'none recorded'}</small></p>}
    <h4>Independent Challenger investigation</h4>
    <p><StatusBadge value={blind?.status??'unavailable'}/>{blind?.assessment?` ${blind.assessment}`:''}</p>
    {blind?.alternative_hypothesis&&<div className="tl-hypothesis"><b>Alternative: {blind.alternative_hypothesis.claim}</b><p>{blind.alternative_hypothesis.explanation}</p><small>{blind.alternative_hypothesis.support_status.replaceAll('_',' ')} · Supporting evidence: {blind.alternative_hypothesis.supporting_evidence_ids.join(', ')||'none'} · Contradicting evidence: {blind.alternative_hypothesis.contradicting_evidence_ids.join(', ')||'none'}</small></div>}
    <h4>Falsification review</h4>
    <p><StatusBadge value={falsification?.status??'unavailable'}/>{falsification?.summary?` ${falsification.summary}`:''}</p>
    {falsification?.alternative_survives!==undefined&&<p>Alternative survives scrutiny: <b>{falsification.alternative_survives?'yes':'no'}</b></p>}
    {findings.map((finding,index)=><div className="tl-hypothesis" key={`${finding.subject}-${index}`}><b>{finding.subject}</b><p>{finding.explanation}</p><small>Evidence references: {finding.evidence_ids.join(', ')||'none'}</small></div>)}
    {!!report.disagreements?.length&&<><h4>Disagreements</h4>{report.disagreements.map((item,index)=><div className="tl-hypothesis" key={`${item.kind}-${index}`}><b>{item.kind.replaceAll('_',' ')}</b><p>{item.claim??item.subject??item.explanation??'Evidence-backed disagreement'}</p><small>Evidence references: {item.evidence_ids?.join(', ')||'none'}</small></div>)}</>}
    {arbitration&&<div className="tl-callout" role="status"><ShieldCheck size={16}/><span><b>{report.mode==='simulation'?'Simulation arbitration':'Arbitration'}: {arbitration.outcome.replaceAll('_',' ')}</b>{arbitration.human_triage_required?' · Human triage required':' · Lead findings supported'}<br/>Validated evidence: {arbitration.validated_evidence_ids.join(', ')||'none'}{arbitration.rejected_evidence_ids.length?` · Rejected references: ${arbitration.rejected_evidence_ids.join(', ')}`:''}<br/>{report.mode==='simulation'?'No production conclusion or remediation verification was produced.':'Remediation verification remains independent and deterministic.'}</span></div>}
  </section>
}

function InvestigationView({data}:{data:Investigation}) {
  return <AppCard>
    <div className="tl-card-head"><div>{data.report.mode==='simulation'?<span className="tl-simulation-badge">SIMULATION · SYNTHETIC · NOT A PRODUCTION VERDICT</span>:<span className="eyebrow">INVESTIGATION REPORT</span>}<h3>Evidence-backed findings</h3></div><div className="tl-investigation-status"><StatusBadge value={data.report.ai_status}/><StatusBadge value={data.report.memory_status}/></div></div>
    <p>{data.report.summary}</p>
    <ChallengerArbitrationView report={data.report}/>
    <h4>Investigation timeline</h4><InvestigationTimeline events={data.report.timeline}/>
    <h4>Possible explanations to review</h4>{data.report.hypotheses.map((hypothesis,index)=><div className="tl-hypothesis" key={`${hypothesis.title}-${index}`}><b>{hypothesis.title}</b><p>{hypothesis.rationale}</p><small>Evidence references: {hypothesis.evidence_ids.join(', ')||'none recorded'}</small></div>)}
    <h4>Historical remediation checks</h4>{data.report.verification.map((result,index)=><div className="tl-mini-verdict" key={result.verification_id??`${result.remediation_id}-${index}`}>{result.verification_id?<StatusBadge value={result.verdict}/>:<p>Verification unavailable; no deterministic verdict was produced.</p>}<details><summary>Deterministic explanation</summary><pre>{JSON.stringify(result.explanation,null,2)}</pre></details></div>)}
    {!data.report.verification.length&&<Empty text={data.report.verification_status==='skipped_simulation'?'Verification skipped in simulation mode; no deterministic production checks were performed.':data.report.verification_status==='unavailable'?'Deterministic verification was unavailable; no verdict was produced.':data.report.verification_status==='skipped_no_candidate'?'Verification skipped: no remediation candidate matched this incident.':'No scoped historical remediation matched this incident.'}/>}
    <h4>Recommended next steps</h4>{data.report.recommended_checks.length?<ul>{data.report.recommended_checks.map(check=><li key={check}>{check}</li>)}</ul>:<p className="tl-visual-empty">No additional checks were recommended in this report.</p>}
    <details><summary>Inspect evidence and architecture references</summary><p>Evidence IDs: {data.report.provenance.evidence_ids.join(', ')||'none'}<br/>Telemetry references: {data.report.provenance.telemetry_refs?.join(', ')||'none'}<br/>Architecture events: {data.report.provenance.architecture_event_ids.join(', ')||'none'}</p></details>
  </AppCard>
}

function ResolveForm({session,incident,component,busy,onDone}:{session:Session;incident:Incident;component?:ComponentRecord;busy:boolean;onDone:()=>void}) {
  const [error,setError]=useState('')
  return <AppCard><h3>Confirm incident resolution</h3><p className="tl-muted">Record what the team confirmed and observed. This saves an outcome and attempts memory retention; it does not execute a production change.</p>
    <form className="tl-form-grid" onSubmit={e=>{e.preventDefault();const f=new FormData(e.currentTarget);setError('');void apiRequest<Outcome>(`/api/v1/incidents/${incident.id}/resolve`,session.token,{method:'POST',body:JSON.stringify({component_id:component?.id,root_cause:f.get('root_cause'),remediation:f.get('remediation'),outcome:f.get('outcome'),lessons:f.get('lessons')})}).then(()=>onDone()).catch(err=>setError(err instanceof Error?err.message:'Resolution could not be recorded'))}}>
      <label><span>Confirmed root cause</span><textarea name="root_cause" required minLength={5} placeholder="Confirmed root cause"/></label>
      <label><span>Action taken</span><textarea name="remediation" required minLength={3} placeholder="Remediation performed"/></label>
      <label><span>Observed result</span><textarea name="outcome" required minLength={3} placeholder="Observed result"/></label>
      <label><span>Lessons for next time (optional)</span><textarea name="lessons" placeholder="Operational lessons"/></label>
      <button className="tl-primary" disabled={busy||!component}>Resolve incident &amp; retain outcome</button>
    </form>{error&&<div role="alert" className="tl-error">{error}</div>}
  </AppCard>
}

function EvidenceForm({session,incident,component,busy,onDone}:{session:Session;incident?:Incident;component?:ComponentRecord;busy:boolean;onDone:()=>void}) {
  const [error,setError]=useState('')
  return <AppCard><h3>Add a human evidence note</h3><p className="tl-muted">Human notes are stored as unverified. Only trusted provider adapters can assign authoritative status.</p>
    <form className="tl-form-grid" onSubmit={e=>{e.preventDefault();const form=e.currentTarget;const f=new FormData(form);setError('');void apiRequest('/api/v1/evidence',session.token,{method:'POST',body:JSON.stringify({incident_id:incident?.id??null,component_id:component?.id??null,provider:String(f.get('provider')),source_ref:String(f.get('source_ref')),evidence_type:String(f.get('evidence_type')),payload:{text:String(f.get('payload'))},observed_at:new Date().toISOString(),environment:component?.environment??null,region:component?.region??null,authority:'unverified'})}).then(()=>{form.reset();onDone()}).catch(err=>setError(err instanceof Error?err.message:'Evidence could not be saved'))}}>
      <label><span>Source or provider</span><input name="provider" required placeholder="Source / provider label"/></label>
      <label><span>Reference</span><input name="source_ref" required placeholder="Runbook, ticket, log reference"/></label>
      <label><span>Evidence type</span><input name="evidence_type" required placeholder="Evidence type"/></label>
        <label className="tl-form-wide"><span>Observation or excerpt</span><textarea name="payload" required placeholder="Observation or excerpt"/></label>
      <button className="tl-primary" disabled={busy}>Attach unverified evidence</button>
    </form>{error&&<div className="tl-error" role="alert">{error}</div>}
  </AppCard>
}
