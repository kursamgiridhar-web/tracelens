import type { AgentStep, AlertItem, Incident, RemediationAction, TelemetryEvidence } from '@/types/incident'

export const incident: Incident = {
  id: 'INC-014',
  service: 'checkout-api',
  severity: 'SEV-1',
  startedAt: '2026-12-16T08:43:00.000Z',
  elapsedSeconds: 19 * 60 + 42,
  sloBurnRate: 14.8,
  summary: 'Checkout requests are timing out in us-east-1; elevated 5xxs affect approximately 23% of active sessions.',
  affectedRegion: 'us-east-1',
  affectedUsers: '~23% of sessions',
}

export const alerts: AlertItem[] = [
  { id: 'ALT-8412', title: 'Checkout p99 latency above 2s', service: 'checkout-api', severity: 'SEV-1', timestamp: '14:31:48', status: 'active', source: 'Prometheus', detail: 'p99 reached 3.42s (threshold 2.00s)' },
  { id: 'ALT-8409', title: 'Payment request error rate elevated', service: 'checkout-api', severity: 'SEV-1', timestamp: '14:30:12', status: 'active', source: 'PagerDuty', detail: '5xx error rate at 8.6% over 5m' },
  { id: 'ALT-8406', title: 'Database pool saturation', service: 'orders-db', severity: 'SEV-2', timestamp: '14:28:03', status: 'correlated', source: 'Datadog', detail: '47 of 50 active connections in use' },
  { id: 'ALT-8398', title: 'Payment retry volume above baseline', service: 'payments-worker', severity: 'SEV-2', timestamp: '14:25:41', status: 'correlated', source: 'Prometheus', detail: 'Retry volume at 3.1× normal traffic' },
  { id: 'ALT-8392', title: 'Order queue consumer lag', service: 'orders-queue', severity: 'SEV-3', timestamp: '14:19:27', status: 'correlated', source: 'Datadog', detail: 'Consumer lag peaked at 4,820 messages' },
]

export const agentSteps: AgentStep[] = [
  {
    id: 'triage',
    title: 'Initial triage · confirm impact',
    timestamp: '14:14:08',
    status: 'complete',
    source: 'Incident intake',
    summary: 'Alert is corroborated by elevated checkout failures; customer impact is ongoing in us-east-1.',
    toolOutput: 'First alert 14:13:00 UTC · checkout-api · 23% of active sessions potentially affected',
    finding: 'Incident confirmed; continue response and preserve evidence.',
  },
  {
    id: 'severity',
    title: 'Severity assessment · SEV-1',
    timestamp: '14:15:21',
    status: 'complete',
    source: 'Impact assessment',
    summary: 'Broad customer-facing checkout degradation and an 8.6% 5xx rate warrant immediate response.',
    toolOutput: 'SEV-1 · affected region us-east-1 · data integrity not indicated by available signals',
    finding: 'Page primary on-call and maintain frequent stakeholder updates.',
  },
  {
    id: 'metrics-query',
    title: 'Query latency and error-rate metrics',
    timestamp: '14:28:44',
    status: 'complete',
    source: 'Metrics connector',
    summary: 'Request latency and failure rate are outside the service SLO.',
    queryLanguage: 'PromQL',
    toolInput: 'histogram_quantile(0.99, sum by (le) (rate(http_request_duration_seconds_bucket{service="checkout-api"}[5m])))',
    toolOutput: 'p99 = 3.42s · baseline = 0.41s · 5xx = 8.6% · burn rate = 14.8×',
    finding: 'Latency began rising at 14:13 UTC, consistent with the first alert.',
  },
  {
    id: 'logs-query',
    title: 'Inspect structured application logs',
    timestamp: '14:30:16',
    status: 'complete',
    source: 'Log connector',
    summary: 'Payment authorization is the dominant source of request timeout errors.',
    queryLanguage: 'LogQL',
    toolInput: '{service="checkout-api", level="error"} |= "upstream timeout" | json',
    toolOutput: '14:31:48.203 ERROR upstream timeout after 3000ms · trace_id=tr-8b2f1d7c',
    finding: 'Repeated upstream timeout messages align with the checkout failures.',
  },
  {
    id: 'trace-query',
    title: 'Follow slow requests across services',
    timestamp: '14:31:08',
    status: 'complete',
    source: 'Trace connector',
    summary: 'Slow traces spend most of their critical path waiting on payment-gateway.',
    queryLanguage: 'TraceQL',
    toolInput: '{ resource.service.name = "checkout-api" && span.http.status_code >= 500 }',
    toolOutput: '28 matching traces · 24 include payment-gateway · median affected span 2.76s',
    finding: 'Distributed trace supports a dependency bottleneck, not yet a confirmed root cause.',
  },
  {
    id: 'hypothesis',
    title: 'Root-cause hypothesis · validation needed',
    timestamp: '14:32:19',
    status: 'running',
    source: 'Evidence synthesis',
    summary: 'Payment gateway degradation may be amplified by checkout retries and saturated downstream connections.',
    toolOutput: 'Confidence: moderate · deployment/config change correlation has not been verified',
    finding: 'Mitigation is proposed for human review; no command has been executed.',
  },
]

export const telemetry: TelemetryEvidence[] = [
  { id: 'latency', kind: 'metric', timestamp: '14:32:10', source: 'Metrics', title: 'API p99 latency', value: '3.42 s', detail: 'SLO target < 0.50 s · +734% baseline', samples: [18, 19, 17, 25, 30, 43, 61, 58, 75, 92, 83, 98] },
  { id: 'error-rate', kind: 'metric', timestamp: '14:32:10', source: 'Metrics', title: 'HTTP 5xx error rate', value: '8.6%', detail: 'SLO target < 0.50% · 5m rolling window', samples: [7, 8, 8, 9, 15, 24, 48, 42, 67, 82, 77, 95] },
  { id: 'pool', kind: 'metric', timestamp: '14:32:10', source: 'Metrics', title: 'DB pool utilization', value: '94%', detail: '47 / 50 connections · threshold 80%', samples: [58, 57, 60, 62, 65, 68, 73, 79, 84, 89, 92, 94] },
  { id: 'log-timeout', kind: 'log', timestamp: '14:31:48.203', source: 'Logs', title: 'Upstream timeout', value: 'ERROR', detail: 'payment-gateway exceeded the 3000ms request deadline', level: 'ERROR', message: 'request failed: upstream timeout after 3000ms', traceId: 'tr-8b2f1d7c' },
  { id: 'log-retry', kind: 'log', timestamp: '14:31:35.902', source: 'Logs', title: 'Retry budget exhausted', value: 'WARN', detail: 'route=/v2/authorize · attempt=3 · retry budget depleted', level: 'WARN', message: 'payment authorization retry budget exhausted', traceId: 'tr-8b2f1d7c' },
  { id: 'log-pool', kind: 'log', timestamp: '14:30:59.117', source: 'Logs', title: 'Connection pool near limit', value: 'WARN', detail: 'pool=orders-primary · active=47 · max=50', level: 'WARN', message: 'connection pool utilization exceeded 90 percent', traceId: 'tr-2a91c4e0' },
  {
    id: 'trace-checkout',
    kind: 'trace',
    timestamp: '14:31:48.203',
    source: 'Traces',
    title: 'checkout.submit → payment.authorize',
    value: '3.18 s',
    detail: 'Payment gateway accounts for 2.76s of critical-path duration',
    traceId: 'tr-8b2f1d7c',
    spans: [
      { name: 'checkout.submit', durationMs: 3180, startMs: 0, status: 'error' },
      { name: 'orders.validate', durationMs: 610, startMs: 115, status: 'ok' },
      { name: 'payment.authorize', durationMs: 2760, startMs: 365, status: 'error' },
      { name: 'payment-gateway POST', durationMs: 2510, startMs: 520, status: 'error' },
    ],
  },
]

export const remediation: RemediationAction = {
  id: 'limit-payment-retries',
  title: 'Reduce payment retry pressure',
  description: 'Temporarily lower retry attempts and cap payment authorization concurrency while the dependency is investigated.',
  risk: 'Medium',
  command: 'kubectl set env deployment/checkout-api PAYMENT_MAX_RETRIES=1 PAYMENT_MAX_INFLIGHT=40 -n production',
  diff: '- PAYMENT_MAX_RETRIES=3\n+ PAYMENT_MAX_RETRIES=1\n- PAYMENT_MAX_INFLIGHT=100\n+ PAYMENT_MAX_INFLIGHT=40',
  rollback: 'Restore PAYMENT_MAX_RETRIES=3 and PAYMENT_MAX_INFLIGHT=100, then verify error rate and latency.',
}

export const communicationDraft = `Incident Update - checkout-api - SEV-1

Status: Investigating
Impact: Checkout requests in us-east-1 are seeing elevated latency and an 8.6% error rate; approximately 23% of active sessions may be affected.
Current actions: Correlating metrics, structured logs, and distributed traces. A retry-pressure mitigation is awaiting human approval; no changes have been executed.
Next update: In 15 minutes.`
