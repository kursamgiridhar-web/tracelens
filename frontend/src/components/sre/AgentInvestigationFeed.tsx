import { Activity, CheckCircle2, CircleDashed, FileText, GitBranch, Radio, SearchCode, Waves } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Card } from '@/components/ui/card'
import { CodeBlock, CodeBlockContent, CodeBlockHeader, CodeBlockTitle } from '@/components/ui/code-block'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Trace, TraceCollapsible, TraceCollapsibleContent, TraceCollapsibleTrigger, TraceDescription, TraceIcon, TraceLine, TraceTitle } from '@/components/ui/trace'
import { agentSteps } from '@/data/mockIncident'
import type { AgentStep } from '@/types/incident'

function stepIcon(status: AgentStep['status']) {
  if (status === 'complete') return <CheckCircle2 size={14} />
  if (status === 'running') return <Radio size={14} />
  return <CircleDashed size={14} />
}

function InvestigationStep({ step }: { step: AgentStep }) {
  return (
    <TraceCollapsible defaultOpen={step.status === 'running'}>
      <TraceCollapsibleTrigger>
        <TraceLine status={step.status === 'running' ? 'running' : undefined} className={`trace-step ${step.status}`}>
          <TraceIcon className={`trace-status ${step.status}`}>{stepIcon(step.status)}</TraceIcon>
          <TraceTitle>{step.title}</TraceTitle>
          <TraceDescription className="tabular-nums">{step.timestamp}</TraceDescription>
          <Badge variant="outline" className="source-badge">{step.source}</Badge>
        </TraceLine>
      </TraceCollapsibleTrigger>
      <TraceCollapsibleContent className="trace-detail">
        <p className="step-summary">{step.summary}</p>
        {step.toolInput && (
          <CodeBlock size="sm" className="query-block">
            <CodeBlockHeader><CodeBlockTitle>{step.queryLanguage} input</CodeBlockTitle><Badge variant="outline" className="query-language">{step.source}</Badge></CodeBlockHeader>
            <CodeBlockContent wrap>{step.toolInput}</CodeBlockContent>
          </CodeBlock>
        )}
        {step.toolOutput && <div className="query-output"><span>RAW OUTPUT</span><code>{step.toolOutput}</code></div>}
        {step.finding && <p className="agent-finding"><i className="status-dot teal" />{step.finding}</p>}
      </TraceCollapsibleContent>
    </TraceCollapsible>
  )
}

export function AgentInvestigationFeed() {
  return (
    <Card className="panel-card investigation-panel">
      <div className="panel-heading investigation-heading">
        <div className="panel-title"><span className="panel-icon agent-icon"><Waves size={16} /></span><div><h2>Agent investigation feed</h2><p>Evidence-led triage · tool inputs and raw outputs</p></div></div>
        <Badge className="agent-live"><span className="status-dot green" /> TRIAGE ACTIVE</Badge>
      </div>
      <section className="agent-section">
        <div className="subsection-heading"><span><SearchCode size={14} /> INCIDENT RESPONSE WORKFLOW</span><span className="tabular-nums">{agentSteps.length} steps</span></div>
        <ScrollArea className="trace-scroll">
          <Trace className="investigation-trace">{agentSteps.map((step) => <InvestigationStep key={step.id} step={step} />)}</Trace>
        </ScrollArea>
      </section>
      <div className="investigation-source-foot"><span><Activity size={12} /> Error rate → latency → resource pressure → dependencies</span><span><FileText size={12} /> Change audit pending</span><span><GitBranch size={12} /> Root cause unconfirmed</span></div>
    </Card>
  )
}
