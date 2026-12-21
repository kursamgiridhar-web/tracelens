import { useMemo, useState } from 'react'
import { Activity, FileText, GitBranch, Search } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Card } from '@/components/ui/card'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { telemetry } from '@/data/mockIncident'
import type { TelemetryEvidence } from '@/types/incident'

function Sparkline({ samples }: { samples: number[] }) {
  return (
    <div className="sparkline" aria-label="Recent metric trend">
      {samples.map((sample, index) => <i key={`${sample}-${index}`} style={{ height: `${Math.max(8, sample)}%` }} />)}
    </div>
  )
}

function MetricCards({ metrics }: { metrics: TelemetryEvidence[] }) {
  return (
    <div className="metric-cards">
      {metrics.map((metric) => (
        <div className="metric-card" key={metric.id}>
          <div className="metric-card-top"><span>{metric.title}</span><span className="metric-source">{metric.source}</span></div>
          <div className="metric-card-main"><b className="metric-value tabular-nums">{metric.value}</b><Sparkline samples={metric.samples ?? []} /></div>
          <p>{metric.detail}</p>
          <time className="tabular-nums">{metric.timestamp} UTC</time>
        </div>
      ))}
    </div>
  )
}

function StructuredLogs({ logs }: { logs: TelemetryEvidence[] }) {
  const [query, setQuery] = useState('')
  const filteredLogs = useMemo(() => logs.filter((log) => `${log.title} ${log.detail} ${log.message} ${log.traceId}`.toLowerCase().includes(query.toLowerCase())), [logs, query])
  return (
    <div className="logs-view">
      <label className="log-search"><Search size={13} /><input aria-label="Filter structured logs" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Filter logs by message, trace ID..." /></label>
      <ScrollArea className="structured-log-scroll">
        <div className="structured-logs">
          {filteredLogs.map((log) => (
            <div className="log-line" key={log.id}>
              <time className="tabular-nums">{log.timestamp}</time>
              <Badge className={`log-level ${log.level?.toLowerCase()}`}>{log.level}</Badge>
              <span className="log-message">{log.message}</span>
              <code>{log.traceId}</code>
            </div>
          ))}
          {filteredLogs.length === 0 && <p className="empty-alerts">No log lines match this filter.</p>}
        </div>
      </ScrollArea>
      <div className="log-detail-line">{filteredLogs.length} matching structured log events · connector data mapped to a common schema</div>
    </div>
  )
}

function TraceWaterfall({ evidence }: { evidence: TelemetryEvidence | undefined }) {
  const spans = evidence?.spans ?? []
  const duration = Math.max(...spans.map((span) => span.startMs + span.durationMs), 1)
  return (
    <div className="waterfall">
      <div className="waterfall-axis"><span>SPAN</span><span>0 ms</span><span>1,000 ms</span><span>2,000 ms</span><span>3,000 ms</span></div>
      {spans.map((span, index) => (
        <div className={`waterfall-row ${index === 0 ? '' : index === 3 ? 'grandchild' : 'child'}`} key={span.name}>
          <span>{span.name}</span>
          <i className={span.status === 'error' ? 'bar-critical' : ''} style={{ left: `${(span.startMs / duration) * 86}%`, width: `${Math.max(1, (span.durationMs / duration) * 86)}%` }} />
          <b className="tabular-nums">{span.durationMs.toLocaleString()} ms</b>
        </div>
      ))}
      <div className="waterfall-legend"><span><i className="legend-indigo" /> Healthy span</span><span><i className="legend-red" /> Bottleneck / error</span><span>Trace ID <code>{evidence?.traceId}</code></span></div>
    </div>
  )
}

export function TelemetryWorkbench() {
  const metrics = telemetry.filter((item) => item.kind === 'metric')
  const logs = telemetry.filter((item) => item.kind === 'log')
  const trace = telemetry.find((item) => item.kind === 'trace')
  return (
    <Card className="panel-card telemetry-workbench">
      <div className="telemetry-section-heading"><div><h2>Telemetry workbench</h2><p>Metrics, structured logs, and distributed traces</p></div><Badge variant="outline" className="evidence-count">{telemetry.length} evidence items</Badge></div>
      <Tabs defaultValue="metrics" className="telemetry-tabs">
        <TabsList className="telemetry-tab-list" variant="line">
          <TabsTrigger value="metrics"><Activity size={14} /> Metrics <span className="tabular-nums">{metrics.length}</span></TabsTrigger>
          <TabsTrigger value="logs"><FileText size={14} /> Structured logs <span className="tabular-nums">{logs.length}</span></TabsTrigger>
          <TabsTrigger value="trace"><GitBranch size={14} /> Trace waterfall <span className="tabular-nums">{trace?.spans?.length ?? 0}</span></TabsTrigger>
        </TabsList>
        <TabsContent value="metrics" className="tab-content"><MetricCards metrics={metrics} /></TabsContent>
        <TabsContent value="logs" className="tab-content"><StructuredLogs logs={logs} /></TabsContent>
        <TabsContent value="trace" className="tab-content"><TraceWaterfall evidence={trace} /></TabsContent>
      </Tabs>
      <div className="telemetry-foot"><span><span className="live-dot" /> SNAPSHOT <time className="tabular-nums">14:32:20 UTC</time></span><span>Provider-neutral connector layer</span></div>
    </Card>
  )
}
