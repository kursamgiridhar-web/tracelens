import { useState } from 'react'
import { AlertTriangle, Check, Clipboard, MessageSquare, RotateCcw, Send, ShieldCheck, X } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { CodeBlock, CodeBlockContent, CodeBlockHeader, CodeBlockTitle } from '@/components/ui/code-block'
import { communicationDraft, remediation } from '@/data/mockIncident'

type Decision = 'pending' | 'approved' | 'rejected'

export function RemediationCommsDrawer() {
  const [decision, setDecision] = useState<Decision>('pending')
  const [draft, setDraft] = useState(communicationDraft)
  const [copyMessage, setCopyMessage] = useState('')
  const [copyError, setCopyError] = useState(false)

  async function copyDraft() {
    if (!navigator.clipboard?.writeText) {
      setCopyError(true)
      setCopyMessage('Clipboard access is unavailable in this browser.')
      return
    }
    try {
      await navigator.clipboard.writeText(draft)
      setCopyError(false)
      setCopyMessage('Status update copied.')
    } catch {
      setCopyError(true)
      setCopyMessage('Could not copy the status update. Check clipboard permissions and try again.')
    }
  }

  return (
    <>
    <Card className="panel-card remediation-panel">
      <div className="panel-heading">
        <div className="panel-title"><span className="panel-icon action-icon"><ShieldCheck size={16} /></span><div><h2>Human approval queue</h2><p>Review proposed mitigation before action</p></div></div>
        <Badge variant="outline" className={`approval-state ${decision}`}><span className="status-dot amber" />{decision === 'pending' ? 'AWAITING REVIEW' : decision.toUpperCase()}</Badge>
      </div>
      <div className="remediation-content">
        <div className="action-title-row"><div><span className="recommendation-label">PROPOSED MITIGATION</span><h3>{remediation.title}</h3></div><Badge variant="outline" className="risk-badge"><AlertTriangle size={12} /> {remediation.risk} RISK</Badge></div>
        <p className="action-description">{remediation.description}</p>
        <div className="guardrail"><ShieldCheck size={14} /><span>Dry-run preview only · command will not execute from this demo</span></div>
        <div className="command-label"><span>COMMAND</span><Badge variant="outline" className="command-target">checkout-api · production</Badge></div>
        <CodeBlock size="sm" className="command-block">
          <CodeBlockHeader><CodeBlockTitle>Proposed configuration change</CodeBlockTitle></CodeBlockHeader>
          <CodeBlockContent wrap>{remediation.command}</CodeBlockContent>
        </CodeBlock>
        <div className="diff-heading"><span>DRY-RUN DIFF PREVIEW</span><span><span className="status-dot green" /> No resources changed</span></div>
        <CodeBlock size="sm" className="diff-block">
          <CodeBlockContent lineNumbers>{remediation.diff}</CodeBlockContent>
        </CodeBlock>
        <div className="rollback-note"><RotateCcw size={13} /><span>Rollback: {remediation.rollback}</span></div>
        {decision === 'pending' ? (
          <div className="approval-actions">
            <Button className="approve-button" onClick={() => setDecision('approved')}><Check size={14} /> Approve &amp; Execute</Button>
            <Button variant="outline" className="reject-button" onClick={() => setDecision('rejected')}><X size={14} /> Reject</Button>
          </div>
        ) : (
          <div className={`decision-banner ${decision}`} role="status">
            {decision === 'approved' ? <><Check size={15} /><span>Approved locally; no command was executed because no executor is connected.</span></> : <><X size={15} /><span>Mitigation rejected. No changes were made.</span></>}
          </div>
        )}
        {decision !== 'pending' && <Button variant="ghost" size="sm" className="reset-decision" onClick={() => setDecision('pending')}>Reset review</Button>}

      </div>
    </Card>

    <Card className="daylight-card comms-card">
      <div className="panel-heading">
        <div className="comms-heading"><div className="panel-title"><span className="panel-icon comms-icon"><MessageSquare size={15} /></span><div><h3>Incident status update</h3><p>Draft for Slack / PagerDuty</p></div></div><Badge variant="outline" className="channel-badge">SLACK + PAGERDUTY</Badge></div>
      </div>
      <div className="comms-content">
        <textarea className="comms-draft" aria-label="Slack and PagerDuty incident status update draft" value={draft} onChange={(event) => { setDraft(event.target.value); setCopyMessage(''); setCopyError(false) }} />
        <div className="comms-actions">
          <Button variant="outline" className="post-draft-button" onClick={copyDraft} disabled={!draft.trim()}><Clipboard size={14} /> Copy update</Button>
          <Button variant="ghost" className="mark-ready-button" onClick={() => { setCopyError(false); setCopyMessage('Draft marked ready for review; no provider is connected.') }} disabled={!draft.trim()}><Send size={14} /> Mark ready</Button>
        </div>
        {copyMessage && <p className={`posted-confirmation ${copyError ? 'error' : ''}`} role="status">{copyError ? <X size={13} /> : <Check size={13} />} {copyMessage}</p>}
        <p className="external-note">No messages sent · provider integrations are disconnected.</p>
      </div>
    </Card>
    </>
  )
}
