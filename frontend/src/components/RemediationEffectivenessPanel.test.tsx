import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { RemediationEffectivenessPanel } from './RemediationEffectivenessPanel'

const incident = { id: 'incident-1', project_id: 'project-1', title: 'Database pressure', description: '', status: 'resolved', occurred_at: '2026-12-20T10:00:00Z' }
const component = { id: 'component-1', project_id: 'project-1', external_id: 'db-api', name: 'Database API', kind: 'api', environment: 'production', region: 'west' }

function response(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
}

function fixtureFetch(attempts: unknown[] = []) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input))
    if (url.pathname.endsWith('/remediations/search')) return response([{ id: 'remediation-1', title: 'Reduce pool', strategy: 'Restore a safe pool limit.' }])
    if (url.pathname.endsWith('/remediation-attempts')) return response(attempts)
    if (url.pathname.endsWith('/relationships')) return response([])
    if (init?.method === 'POST' && url.pathname.endsWith('/attempts')) return response({ id: 'attempt-1' }, 201)
    throw new Error(`Unexpected request ${init?.method ?? 'GET'} ${url.pathname}`)
  })
}

describe('RemediationEffectivenessPanel', () => {
  afterEach(() => { cleanup(); vi.unstubAllGlobals() })

  it('distinguishes a missing structured execution record from an evaluation', async () => {
    vi.stubGlobal('fetch', fixtureFetch())
    render(<RemediationEffectivenessPanel incident={incident} component={component} outcomeId="outcome-1" projectId="project-1" confirmedRemediation="Set pool maximum to twelve." token="token" incidents={[incident]} evidence={[]}/>)
    expect(await screen.findByText(/Not recorded:/)).toBeTruthy()
    expect(screen.queryByText(/No project remediation candidate is linked/)).toBeNull()
  })

  it('submits an immutable predeclared plan before any execution report exists', async () => {
    const fetchMock = fixtureFetch()
    vi.stubGlobal('fetch', fetchMock)
    render(<RemediationEffectivenessPanel incident={incident} component={component} outcomeId="outcome-1" projectId="project-1" confirmedRemediation="Set pool maximum to twelve." token="token" incidents={[incident]} evidence={[]}/>)
    await screen.findByRole('combobox', { name: 'Recorded remediation' })
    fireEvent.change(screen.getByLabelText('Baseline start'), { target: { value: '2026-12-20T08:00' } })
    fireEvent.change(screen.getByLabelText('Baseline end'), { target: { value: '2026-12-20T09:00' } })
    fireEvent.change(screen.getByLabelText('Metric'), { target: { value: 'http.errors' } })
    fireEvent.change(screen.getByLabelText('Target threshold'), { target: { value: '2' } })
    fireEvent.click(screen.getByRole('button', { name: 'Predeclare and record remediation attempt' }))
    await screen.findByText(/Not recorded:/)
    const createCall = fetchMock.mock.calls.find(([input, init]) => new URL(String(input)).pathname.endsWith('/attempts') && init?.method === 'POST')
    expect(createCall).toBeTruthy()
    const body = JSON.parse(String(createCall?.[1]?.body)) as { outcome_id: string; plan: { metric_targets: Array<{ metric_name: string; threshold: number }> } }
    expect(body.outcome_id).toBe('outcome-1')
    expect(body.plan.metric_targets[0]).toMatchObject({ metric_name: 'http.errors', threshold: 2 })
  })
})
