import { fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import {
  ArchitectureDependencyGraph,
  IncidentTrendChart,
  InvestigationTimeline,
  MemoryRecallFlow,
  StatusBadge,
  TelemetryMetricList,
} from './WorkspaceVisuals'
import type { ComponentRecord, ComponentTelemetry } from '@/lib/api'

const service: ComponentRecord = {
  id: 'api-1',
  project_id: 'project-1',
  external_id: 'orders-api',
  name: 'Orders API',
  kind: 'service',
  environment: 'production',
  region: 'us-east-1',
}

describe('workspace data visualizations', () => {
  it('plots only the provided daily incident counts and labels the chart accessibly', () => {
    render(<IncidentTrendChart points={[{ label: 'Mon', count: 0 }, { label: 'Tue', count: 2 }]} />)

    expect(screen.getByRole('img', { name: 'Incidents recorded per day: Mon 0, Tue 2' })).toBeTruthy()
    expect(screen.getByText('Tue')).toBeTruthy()
    expect(document.querySelectorAll('.tl-chart-bar')).toHaveLength(1)
  })

  it('renders recorded dependencies as selectable service nodes', () => {
    const dependency = { ...service, id: 'db-1', name: 'Orders DB', external_id: 'orders-db', kind: 'database' }
    const onSelect = vi.fn()
    render(
      <ArchitectureDependencyGraph
        service={service}
        dependencies={[dependency.id]}
        components={[service, dependency]}
        onSelect={onSelect}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: /Orders DB/ }))
    expect(onSelect).toHaveBeenCalledWith('db-1')
    expect(screen.getByText('depends on')).toBeTruthy()
  })

  it('shows numeric telemetry samples and plots multi-point provider series', () => {
    const metrics: ComponentTelemetry['sources']['prometheus']['metrics'] = [
      { name: 'http_requests_total', status: 'success', result: [{ values: [[1, '4'], [2, '9'], [3, '12']] }] },
      { name: 'request_rate', value: 12, unit: 'requests/minute' },
    ]
    render(<TelemetryMetricList metrics={metrics} />)

    expect(screen.getByRole('img', { name: 'http_requests_total trend from 3 returned samples' })).toBeTruthy()
    expect(screen.getByText('12 requests/minute')).toBeTruthy()
  })

  it('renders investigation events in an accessible timeline and normalizes provider state', () => {
    render(
      <>
        <InvestigationTimeline events={[{
          type: 'evidence_collected',
          at: '2026-12-16T12:00:00Z',
          description: 'Collected one scoped observation.',
        }]} />
        <StatusBadge value="not_configured" />
      </>,
    )

    expect(screen.getByRole('list', { name: 'Investigation timeline' })).toBeTruthy()
    expect(screen.getByText('Collected one scoped observation.')).toBeTruthy()
    expect(screen.getByText('Not connected')).toBeTruthy()
  })

  it('explains experience-memory recall using the current query and returned count', () => {
    render(<MemoryRecallFlow query="database timeout" status="local_only" returnedCount={2} />)

    expect(screen.getByRole('group', { name: 'Experience recall process' })).toBeTruthy()
    expect(screen.getByText('database timeout')).toBeTruthy()
    expect(screen.getByText('local only')).toBeTruthy()
    expect(within(screen.getByRole('group', { name: 'Experience recall process' })).getByText('2', { selector: 'b' })).toBeTruthy()
  })
})
