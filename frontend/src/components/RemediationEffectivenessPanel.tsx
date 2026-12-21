import { useCallback, useEffect, useMemo, useState } from 'react'
import { apiRequest, type ComponentRecord, type Incident } from '@/lib/api'

type Remediation = { id: string; title: string; strategy: string }
type ExecutionReport = { id: string; report_number: number; executor_label: string; execution_result: string; executed_at: string; details: string; evidence_ids: string[]; confirmation_status: 'unreviewed'|'confirmed'|'disputed'; review_history: Array<{decision_number:number;decision:string;reviewer_id:string|null;reason:string;decided_at:string;evidence_ids:string[]}> }
type Attempt = { id: string; remediation_id: string; incident_id: string; status: string; created_at: string; plan_snapshot: Record<string, unknown>; reports: ExecutionReport[]; can_review: boolean }
type Review = { id: string; evaluation_number: number; status: string; observation_window: Record<string, unknown>; baseline_measurements: Record<string, unknown>; post_measurements: Record<string, unknown>; coverage: Record<string, unknown>; evidence_ids: string[]; reasons: string[] }
type Relationship = { id: string; later_incident_id: string; proposed_type: string; reason: string; status: string; evidence_ids: string[]; can_review: boolean; review_reason: string | null; decision_history: Array<{decision_number:number;decision:string;reviewer_id:string|null;reason:string;decided_at:string;evidence_ids:string[]}> }
type EvidenceRef = { id: string; incident_id: string | null; component_id: string | null }

export function RemediationEffectivenessPanel({
  incident, component, outcomeId, projectId, confirmedRemediation, token, incidents, evidence,
}: {
  incident: Incident; component: ComponentRecord; outcomeId: string; projectId: string
  confirmedRemediation: string; token: string
  incidents: Incident[]; evidence: EvidenceRef[]
}) {
  const [remediations, setRemediations] = useState<Remediation[]>([])
  const [attempts, setAttempts] = useState<Attempt[]>([])
  const [reviews, setReviews] = useState<Record<string, Review[]>>({})
  const [relationships, setRelationships] = useState<Relationship[]>([])
  const [remediationId, setRemediationId] = useState('')
  const [baselineStart, setBaselineStart] = useState('')
  const [baselineEnd, setBaselineEnd] = useState('')
  const [windowSeconds, setWindowSeconds] = useState('3600')
  const [metricName, setMetricName] = useState('')
  const [operator, setOperator] = useState<'lte'|'gte'>('lte')
  const [threshold, setThreshold] = useState('')
  const [laterIncidentId, setLaterIncidentId] = useState('')
  const [relationshipEvidence, setRelationshipEvidence] = useState<string[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    const [candidates, rows, links] = await Promise.all([
      apiRequest<Remediation[]>(`/api/v1/remediations/search?project_id=${encodeURIComponent(component.project_id)}&component_id=${encodeURIComponent(component.id)}&environment=${encodeURIComponent(component.environment)}${component.region ? `&region=${encodeURIComponent(component.region)}` : ''}`, token),
      apiRequest<Attempt[]>(`/api/v1/incidents/${incident.id}/remediation-attempts`, token),
      apiRequest<Relationship[]>(`/api/v1/incidents/${incident.id}/relationships`, token),
    ])
    setRemediations(current => candidates.length ? candidates : current)
    setAttempts(rows.filter(row => row.incident_id === incident.id && row.reports !== undefined))
    setRelationships(links)
    if (!remediationId && candidates[0]) setRemediationId(candidates[0].id)
    const reviewRows = await Promise.all(rows.map(async row => [row.id, await apiRequest<Review[]>(`/api/v1/remediation-attempts/${row.id}/effectiveness-reviews`, token)] as const))
    setReviews(Object.fromEntries(reviewRows))
  }, [component, incident.id, remediationId, token])

  useEffect(() => { void load().catch(value => setError(value instanceof Error ? value.message : 'Unable to load remediation history')) }, [load])
  const laterIncidents = useMemo(() => incidents.filter(item => item.project_id === incident.project_id && item.id !== incident.id && item.occurred_at > incident.occurred_at), [incident, incidents])
  const laterEvidence = useMemo(() => evidence.filter(item => item.incident_id === laterIncidentId && item.component_id === component.id), [component.id, evidence, laterIncidentId])

  async function createAttempt(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('')
    try {
      await apiRequest(`/api/v1/remediations/${remediationId}/attempts`, token, { method: 'POST', body: JSON.stringify({
        incident_id: incident.id, component_id: component.id, environment: component.environment, region: component.region,
        outcome_id: outcomeId, plan: { baseline_start: new Date(baselineStart).toISOString(), baseline_end: new Date(baselineEnd).toISOString(),
          observation_window_seconds: Number(windowSeconds), metric_targets: [{ metric_name: metricName, operator, threshold: Number(threshold), aggregation: 'mean', minimum_samples: 3, max_gap_seconds: 300 }] },
      }) })
      await load()
    } catch (value) { setError(value instanceof Error ? value.message : 'Attempt could not be recorded') }
    finally { setBusy(false) }
  }

  async function registerConfirmedRemediation() {
    if (!confirmedRemediation.trim()) return
    setBusy(true); setError('')
    try {
      const created = await apiRequest<Remediation>('/api/v1/remediations', token, { method: 'POST', body: JSON.stringify({
        project_id: projectId, title: confirmedRemediation.trim().slice(0, 200), strategy: confirmedRemediation.trim(),
        root_cause_confidence: null, historical_success_rate: null,
      }) })
      setRemediations([created]); setRemediationId(created.id)
    } catch (failure) { setError(failure instanceof Error ? failure.message : 'Remediation could not be registered') }
    finally { setBusy(false) }
  }

  async function recordExecution(event: React.FormEvent<HTMLFormElement>, attempt: Attempt) {
    event.preventDefault(); const form = new FormData(event.currentTarget); setBusy(true); setError('')
    try {
      await apiRequest(`/api/v1/remediation-attempts/${attempt.id}/execution-reports`, token, { method: 'POST', body: JSON.stringify({
        executor_label: form.get('executor_label'), executed_at: new Date(String(form.get('executed_at'))).toISOString(),
        execution_result: form.get('execution_result'), details: form.get('details'),
        evidence_ids: String(form.get('evidence_ids') ?? '').split(',').map(item => item.trim()).filter(Boolean),
      }) })
      await load()
    } catch (value) { setError(value instanceof Error ? value.message : 'Execution report could not be recorded') }
    finally { setBusy(false) }
  }

  async function decision(attempt: Attempt, value: 'confirmed'|'disputed') {
    setBusy(true); setError('')
    try { await apiRequest(`/api/v1/remediation-attempts/${attempt.id}/confirmations`, token, { method: 'POST', body: JSON.stringify({ decision: value, reason: value === 'confirmed' ? 'Execution independently reviewed.' : 'Execution report disputed pending correction.' }) }); await load() }
    catch (failure) { setError(failure instanceof Error ? failure.message : 'Review could not be saved') }
    finally { setBusy(false) }
  }

  async function evaluate(attempt: Attempt) {
    setBusy(true); setError('')
    try { await apiRequest(`/api/v1/remediation-attempts/${attempt.id}/effectiveness-reviews`, token, { method: 'POST' }); await load() }
    catch (failure) { setError(failure instanceof Error ? failure.message : 'Evaluation could not be saved') }
    finally { setBusy(false) }
  }

  async function proposeRelationship(event: React.FormEvent<HTMLFormElement>, attempt: Attempt) {
    event.preventDefault(); const form = new FormData(event.currentTarget); setBusy(true); setError('')
    try { await apiRequest(`/api/v1/incidents/${incident.id}/relationships`, token, { method: 'POST', body: JSON.stringify({
      attempt_id: attempt.id, later_incident_id: laterIncidentId, proposed_type: form.get('proposed_type'),
      reason: form.get('reason'), evidence_ids: relationshipEvidence,
    }) }); setRelationshipEvidence([]); await load() }
    catch (failure) { setError(failure instanceof Error ? failure.message : 'Relationship could not be proposed') }
    finally { setBusy(false) }
  }

  async function decideRelationship(link: Relationship, decisionValue: 'confirmed_exact_recurrence'|'confirmed_related_recurrence'|'rejected') {
    const ids = decisionValue === 'rejected' ? [] : link.evidence_ids
    setBusy(true); setError('')
    try { await apiRequest(`/api/v1/incident-relationships/${link.id}/decisions`, token, { method: 'POST', body: JSON.stringify({ decision: decisionValue, reason: decisionValue === 'rejected' ? 'Evidence did not establish recurrence.' : 'Reviewed as a qualifying recurrence.', evidence_ids: ids }) }); await load() }
    catch (failure) { setError(failure instanceof Error ? failure.message : 'Relationship review failed') }
    finally { setBusy(false) }
  }

  return <section aria-label="Remediation effectiveness" className="tl-card">
    <div className="tl-card-head"><div><h3>Remediation execution and effectiveness</h3><p className="tl-muted">Proposed strategies and verifier results are not execution records. Effectiveness stays unknown without complete trusted coverage.</p></div></div>
    {remediations.length ? <form className="tl-form-grid" onSubmit={createAttempt}>
      <label className="tl-label">Recorded remediation<select value={remediationId} onChange={event => setRemediationId(event.target.value)}>{remediations.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}</select></label>
      <label className="tl-label">Baseline start<input aria-label="Baseline start" type="datetime-local" required value={baselineStart} onChange={event => setBaselineStart(event.target.value)}/></label>
      <label className="tl-label">Baseline end<input aria-label="Baseline end" type="datetime-local" required value={baselineEnd} onChange={event => setBaselineEnd(event.target.value)}/></label>
      <label className="tl-label">Observation window seconds<input type="number" min="60" max="7776000" required value={windowSeconds} onChange={event => setWindowSeconds(event.target.value)}/></label>
      <label className="tl-label">Metric<input required value={metricName} onChange={event => setMetricName(event.target.value)} placeholder="http.server.request.duration"/></label>
      <label className="tl-label">Target operator<select value={operator} onChange={event => setOperator(event.target.value as 'lte'|'gte')}><option value="lte">At or below</option><option value="gte">At or above</option></select></label>
      <label className="tl-label">Target threshold<input type="number" step="any" required value={threshold} onChange={event => setThreshold(event.target.value)}/></label>
      <button disabled={busy}>Predeclare and record remediation attempt</button>
    </form> : <><p className="tl-visual-empty">No project remediation candidate is linked to this service. Registering a strategy does not report that it was executed.</p>{confirmedRemediation.trim() && <button disabled={busy} onClick={() => void registerConfirmedRemediation()}>Register confirmed remediation text as a trackable strategy</button>}</>}
    {error && <p role="alert" className="tl-error">{error}</p>}
    {!attempts.length && <p className="tl-visual-empty">Not recorded: this post-mortem has no structured remediation attempt.</p>}
    {attempts.map(attempt => <article key={attempt.id} className="tl-memory">
      <div><b>Attempt {attempt.id}</b><p>Execution state: <strong>{attempt.status}</strong></p><p>Plan predeclared {new Date(attempt.created_at).toLocaleString()}; observation window and metric target are immutable.</p>
        <p>Predeclared metric plan: {JSON.stringify(attempt.plan_snapshot.metric_targets)} · baseline {String(attempt.plan_snapshot.baseline_start)} to {String(attempt.plan_snapshot.baseline_end)}</p>
        <form className="tl-form-grid" onSubmit={event => void recordExecution(event, attempt)}>
          <label className="tl-label">Executor<input name="executor_label" required placeholder="Name or team"/></label>
          <label className="tl-label">Executed at<input name="executed_at" type="datetime-local" required/></label>
          <label className="tl-label">Reported result<select name="execution_result"><option value="succeeded">Succeeded (reported)</option><option value="failed">Failed</option><option value="rolled_back">Rolled back</option><option value="partial">Partial</option><option value="unknown">Unknown</option></select></label>
          <label className="tl-label">Execution details<textarea name="details" required minLength={3}/></label>
          <label className="tl-label">Supporting evidence IDs (comma-separated)<input name="evidence_ids" placeholder="Optional scoped evidence IDs"/></label>
          <button disabled={busy}>Append execution report</button>
        </form>
        {attempt.reports.map(report => <div key={report.id}><p>Report #{report.report_number}: {report.execution_result} · {report.confirmation_status} · {new Date(report.executed_at).toLocaleString()} · {report.details} · evidence {report.evidence_ids.join(', ') || 'none'}</p>{report.review_history.map(item=><small key={item.decision_number}>Review #{item.decision_number}: {item.decision} by {item.reviewer_id ?? 'removed user'} at {new Date(item.decided_at).toLocaleString()} · {item.reason} · evidence {item.evidence_ids.join(', ') || 'none'}</small>)}</div>)}
        {attempt.reports.length > 0 && <div className="tl-actions">{attempt.can_review && <><button disabled={busy} onClick={() => void decision(attempt, 'confirmed')}>Confirm execution</button><button disabled={busy} onClick={() => void decision(attempt, 'disputed')}>Dispute execution</button></>}<button disabled={busy} onClick={() => void evaluate(attempt)}>Append effectiveness evaluation</button></div>}
        {(reviews[attempt.id] ?? []).map(review => <section key={review.id} aria-label={`Effectiveness review ${review.evaluation_number}`}><h4>Effectiveness review #{review.evaluation_number}: {review.status}</h4><p>Window: {JSON.stringify(review.observation_window)}</p><p>Baseline: {JSON.stringify(review.baseline_measurements)}</p><p>Post-action: {JSON.stringify(review.post_measurements)}</p><p>Coverage: {JSON.stringify(review.coverage)}</p><p>Evidence: {review.evidence_ids.join(', ') || 'none'}</p><p>{review.reasons.join('; ')}</p></section>)}
        {laterIncidents.length > 0 && <form className="tl-form-grid" onSubmit={event => void proposeRelationship(event, attempt)}><label className="tl-label">Possible later recurrence<select required value={laterIncidentId} onChange={event => { setLaterIncidentId(event.target.value); setRelationshipEvidence([]) }}><option value="">Select incident</option>{laterIncidents.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}</select></label><label className="tl-label">Relationship<select name="proposed_type"><option value="uncertain">Uncertain</option><option value="exact_duplicate">Exact duplicate candidate</option><option value="related_recurrence">Related recurrence candidate</option><option value="different_root_cause">Different root cause candidate</option></select></label><label className="tl-label">Reason<input name="reason" required minLength={3}/></label><label className="tl-label">Same-component evidence<select multiple value={relationshipEvidence} onChange={event => setRelationshipEvidence(Array.from(event.target.selectedOptions, option => option.value))}>{laterEvidence.map(item => <option key={item.id} value={item.id}>{item.id}</option>)}</select></label><button disabled={busy || !relationshipEvidence.length}>Submit recurrence candidate</button></form>}
      </div>
    </article>)}
    {relationships.map(link => <article key={link.id}><b>Recurrence candidate · {link.status}</b><p>{link.reason}{link.review_reason ? ` · Review: ${link.review_reason}` : ''}</p>{link.decision_history.map(item=><small key={item.decision_number}>Review #{item.decision_number}: {item.decision} by {item.reviewer_id ?? 'removed user'} at {new Date(item.decided_at).toLocaleString()} · {item.reason}</small>)}{link.can_review && link.status === 'candidate' && <div className="tl-actions"><button disabled={busy} onClick={() => void decideRelationship(link, 'confirmed_exact_recurrence')}>Confirm exact recurrence</button><button disabled={busy} onClick={() => void decideRelationship(link, 'confirmed_related_recurrence')}>Confirm related recurrence</button><button disabled={busy} onClick={() => void decideRelationship(link, 'rejected')}>Reject candidate</button></div>}</article>)}
  </section>
}
