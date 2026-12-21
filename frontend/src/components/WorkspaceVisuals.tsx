import { ArrowRight, Network, Workflow } from 'lucide-react'
import type { ComponentRecord, ComponentTelemetry } from '@/lib/api'

export type IncidentTrendPoint = { label: string; count: number }
export type InvestigationEvent = { type: string; at: string; description: string }

export function IncidentTrendChart({ points }: { points: IncidentTrendPoint[] }) {
  const width = 680
  const height = 220
  const left = 38
  const right = 12
  const top = 14
  const bottom = 34
  const chartHeight = height - top - bottom
  const max = Math.max(1, ...points.map(point => point.count))
  const ticks = Array.from({ length: 4 }, (_, index) => Math.round((max * index) / 3))
    .filter((tick, index, values) => values.indexOf(tick) === index)

  return (
    <div className="tl-chart-frame">
      <svg
        className="tl-incident-chart"
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`Incidents recorded per day: ${points.map(point => `${point.label} ${point.count}`).join(', ')}`}
      >
        {ticks.map((tick, index) => {
          const y = top + chartHeight - (tick / max) * chartHeight
          return (
            <g key={`${tick}-${index}`}>
              <line x1={left} x2={width - right} y1={y} y2={y} className="tl-chart-gridline" />
              <text x={left - 10} y={y + 3} textAnchor="end" className="tl-chart-axis">{tick}</text>
            </g>
          )
        })}
        {points.map((point, index) => {
          const slot = (width - left - right) / points.length
          const barWidth = Math.min(34, slot * 0.54)
          const barHeight = (point.count / max) * chartHeight
          const x = left + slot * index + (slot - barWidth) / 2
          const y = top + chartHeight - barHeight
          return (
            <g key={`${point.label}-${index}`}>
              {point.count > 0 && (
                <rect x={x} y={y} width={barWidth} height={barHeight} rx="5" className="tl-chart-bar">
                  <title>{`${point.count} ${point.count === 1 ? 'incident' : 'incidents'} on ${point.label}`}</title>
                </rect>
              )}
              <text x={x + barWidth / 2} y={height - 10} textAnchor="middle" className="tl-chart-day">
                {point.label}
              </text>
            </g>
          )
        })}
      </svg>
    </div>
  )
}

export function ArchitectureDependencyGraph({
  service,
  dependencies,
  components,
  onSelect,
}: {
  service: ComponentRecord
  dependencies: string[]
  components: ComponentRecord[]
  onSelect: (componentId: string) => void
}) {
  const targets = dependencies.map(id => components.find(component => component.id === id) ?? {
    id,
    name: id,
    external_id: id,
    kind: 'unknown',
    project_id: service.project_id,
    environment: service.environment,
    region: null,
  })

  return (
    <div
      className="tl-dependency-graph"
      role="group"
      aria-label={`Current dependencies for ${service.name}`}
    >
      <div className="tl-graph-origin">
        <span className="tl-graph-node-icon"><Network size={16} /></span>
        <span><b>{service.name}</b><small>This service</small></span>
      </div>
      {targets.length ? targets.map(target => (
        <div className="tl-graph-edge" key={target.id}>
          <div className="tl-graph-connector" aria-hidden="true"><i /></div>
          <span className="tl-graph-relation">depends on</span>
          <ArrowRight size={14} aria-hidden="true" />
          <button className="tl-graph-target" disabled={!components.some(component => component.id === target.id)} onClick={() => onSelect(target.id)}>
            <b>{target.name}</b><small>{target.kind} · {target.environment}</small>
          </button>
        </div>
      )) : (
        <p className="tl-graph-empty">No dependency edges are recorded for this service and environment.</p>
      )}
      <p className="tl-graph-caption">Only recorded architecture relationships are shown. Select a dependency to inspect its own history.</p>
    </div>
  )
}

function metricSamples(metric: ComponentTelemetry['sources']['prometheus']['metrics'][number]) {
  const samples: number[] = []
  if (typeof metric.value === 'number' && Number.isFinite(metric.value)) samples.push(metric.value)

  for (const result of metric.result ?? []) {
    if (!result || typeof result !== 'object') continue
    const record = result as Record<string, unknown>
    const values = Array.isArray(record.values) ? record.values : []
    const value = Array.isArray(record.value) ? [record.value] : []
    for (const sample of [...values, ...value]) {
      if (!Array.isArray(sample) || sample.length < 2) continue
      const parsed = Number(sample[1])
      if (Number.isFinite(parsed)) samples.push(parsed)
    }
  }
  return samples.slice(-36)
}

export function TelemetryMetricList({
  metrics,
}: {
  metrics: ComponentTelemetry['sources']['prometheus']['metrics']
}) {
  if (!metrics.length) {
    return <p className="tl-visual-empty">No numeric metric samples were returned for this query.</p>
  }

  return (
    <div className="tl-metric-list" aria-label="Returned telemetry metrics">
      {metrics.map((metric, index) => {
        const samples = metricSamples(metric)
        const min = Math.min(...samples)
        const max = Math.max(...samples)
        const range = max - min || 1
        const points = samples.map((value, sampleIndex) => {
          const x = samples.length === 1 ? 50 : (sampleIndex / (samples.length - 1)) * 100
          const y = 28 - ((value - min) / range) * 22
          return `${x},${y}`
        }).join(' ')
        return (
          <article className="tl-metric-item" key={`${metric.name}-${index}`}>
            <div className="tl-metric-label">
              <b>{metric.name}</b>
              <span>{metric.unit ?? (samples.length > 1 ? 'sampled values' : 'latest value')}</span>
            </div>
            {samples.length > 1 ? (
              <svg
                className="tl-metric-sparkline"
                viewBox="0 0 100 32"
                role="img"
                aria-label={`${metric.name} trend from ${samples.length} returned samples`}
                preserveAspectRatio="none"
              >
                <polyline points={points} />
              </svg>
            ) : (
              <div className="tl-metric-value">
                {samples.length ? `${samples[0]}${metric.unit ? ` ${metric.unit}` : ''}` : 'No numeric sample'}
              </div>
            )}
            {metric.status && <small className="tl-metric-note">Source status: {metric.status}</small>}
          </article>
        )
      })}
    </div>
  )
}

function textField(record: Record<string, unknown>, keys: string[]) {
  for (const key of keys) {
    const value = record[key]
    if (typeof value === 'string' || typeof value === 'number') return String(value)
  }
  return ''
}

export function TelemetrySignalSamples({
  traces,
  logs,
}: {
  traces: unknown[]
  logs: unknown[]
}) {
  const traceRecords = traces.filter((value): value is Record<string, unknown> =>
    Boolean(value) && typeof value === 'object' && !Array.isArray(value))
  const logEntries = logs.flatMap((value, index) => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return []
    const record = value as Record<string, unknown>
    const values = Array.isArray(record.values) ? record.values : []
    if (values.length) {
      return values.map((entry, entryIndex) => {
        const tuple = Array.isArray(entry) ? entry : []
        return {
          id: `${index}-${entryIndex}`,
          at: typeof tuple[0] === 'string' || typeof tuple[0] === 'number' ? String(tuple[0]) : '',
          message: typeof tuple[1] === 'string' ? tuple[1] : JSON.stringify(tuple[1] ?? ''),
        }
      })
    }
    return [{
      id: String(record.timestamp ?? index),
      at: textField(record, ['timestamp', 'time', 'ts']),
      message: textField(record, ['line', 'message', 'body']),
    }].filter(entry => entry.message)
  }).slice(0, 8)

  return (
    <div className="tl-signal-grid">
      <section className="tl-signal-panel">
        <div className="tl-card-head"><h4>Trace samples</h4><span>{traceRecords.length} returned</span></div>
        {traceRecords.length ? traceRecords.slice(0, 8).map((trace, index) => (
          <div className="tl-signal-row" key={`${textField(trace, ['traceID', 'trace_id', 'id'])}-${index}`}>
            <span className="tl-signal-icon"><Workflow size={14}/></span>
            <div><b>{textField(trace, ['rootTraceName', 'name', 'operationName']) || `Trace sample ${index + 1}`}</b>
              <small>{textField(trace, ['traceID', 'trace_id', 'id']) || 'Trace identifier not supplied'}</small>
              <small>{textField(trace, ['duration_ms', 'durationMs']) ? `Duration ${textField(trace, ['duration_ms', 'durationMs'])} ms · ` : ''}{textField(trace, ['status', 'statusCode']) || 'Status not supplied'}</small>
            </div>
          </div>
        )) : <p className="tl-visual-empty">No trace samples were returned.</p>}
      </section>
      <section className="tl-signal-panel">
        <div className="tl-card-head"><h4>Recent log samples</h4><span>{logEntries.length} shown</span></div>
        {logEntries.length ? logEntries.map(entry => (
          <div className="tl-log-row" key={entry.id}>
            {entry.at && <time>{entry.at}</time>}
            <code>{entry.message}</code>
          </div>
        )) : <p className="tl-visual-empty">No log samples were returned.</p>}
      </section>
    </div>
  )
}

export function MemoryRecallFlow({
  query,
  status,
  returnedCount,
}: {
  query: string
  status: string
  returnedCount: number
}) {
  return (
    <div className="tl-memory-flow" role="group" aria-label="Experience recall process">
      <div><span>1</span><small>Search phrase</small><b title={query}>{query || 'No query entered'}</b></div>
      <ArrowRight size={16} aria-hidden="true"/>
      <div><span>2</span><small>Memory source</small><b>{status.replaceAll('_', ' ')}</b></div>
      <ArrowRight size={16} aria-hidden="true"/>
      <div><span>3</span><small>Results returned</small><b>{returnedCount}</b></div>
    </div>
  )
}

export function InvestigationTimeline({ events }: { events: InvestigationEvent[] }) {
  if (!events.length) {
    return <p className="tl-visual-empty">This report has no timeline events. Its evidence and decision details remain available below.</p>
  }

  return (
    <ol className="tl-investigation-timeline" aria-label="Investigation timeline">
      {events.map((event, index) => (
        <li key={`${event.at}-${event.type}-${index}`}>
          <span className="tl-timeline-marker"><Workflow size={13} /></span>
          <div>
            <b>{event.type.replaceAll('_', ' ')}</b>
            <time dateTime={event.at}>{new Date(event.at).toLocaleString()}</time>
            <p>{event.description}</p>
          </div>
        </li>
      ))}
    </ol>
  )
}

export function StatusBadge({ value }: { value: string }) {
  const normalized = value.toLowerCase().replaceAll('_', '-')
  const labels: Record<string, string> = {
    connected: 'Connected',
    synthetic: 'Synthetic sample',
    partial: 'Partially available',
    unavailable: 'Unavailable',
    'not-configured': 'Not connected',
    'link-available': 'Link available',
    retained: 'Retained',
    'local-only': 'Local only',
    not_queried: 'Not queried',
    'not-queried': 'Not queried',
    failed: 'Failed',
    completed: 'Completed',
    queued: 'Queued',
    running: 'Running',
    open: 'Open',
    resolved: 'Resolved',
    active: 'Active',
    acknowledged: 'Acknowledged',
  }
  return <span className={`tl-status-badge ${normalized}`} title={value}>{labels[normalized] ?? value.replaceAll('_', ' ')}</span>
}
