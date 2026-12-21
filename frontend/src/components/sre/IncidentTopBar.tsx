import { useEffect, useState } from 'react'
import { ArrowUpRight, Check, Clock3, Siren } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { incident } from '@/data/mockIncident'

export type IncidentStatus = 'Investigating' | 'Acknowledged' | 'Escalated' | 'Resolved'

function formatElapsed(seconds: number) {
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  const remainder = seconds % 60
  return [hours, minutes, remainder].map((part) => String(part).padStart(2, '0')).join(':')
}

export function IncidentTopBar() {
  const [status, setStatus] = useState<IncidentStatus>('Investigating')
  const [elapsed, setElapsed] = useState(incident.elapsedSeconds)

  useEffect(() => {
    const timerId = window.setInterval(() => setElapsed((value) => value + 1), 1000)
    return () => window.clearInterval(timerId)
  }, [])

  return (
    <div className="incident-toolbar">
      <div className="incident-identity">
        <span className="incident-id">{incident.id}</span>
        <span className="toolbar-divider" />
        <span className="service-name"><span className="service-dot"><i /></span>{incident.service}</span>
        <Badge className="severity-badge"><span className="status-dot red" />{incident.severity}</Badge>
        <span className="elapsed"><Clock3 size={14} /><span className="tabular-nums">{formatElapsed(elapsed)}</span></span>
        <Badge variant="outline" className="burn-pill"><span className="burn-pulse" />SLO BURN <b className="tabular-nums">{incident.sloBurnRate}×</b></Badge>
        <span className="toolbar-state"><span className={`status-dot ${status === 'Resolved' ? 'green' : 'red'}`} />{status}</span>
      </div>
      <div className="incident-actions">
        <Button size="sm" variant="outline" className="ack-button" onClick={() => setStatus('Acknowledged')} disabled={status === 'Resolved'}>
          <Check size={14} /> ACK
        </Button>
        <Button size="sm" variant="outline" className="escalate-button" onClick={() => setStatus('Escalated')} disabled={status === 'Resolved'}>
          <ArrowUpRight size={14} /> Escalate
        </Button>
        <Button size="sm" className="resolve-button" onClick={() => setStatus('Resolved')} disabled={status === 'Resolved'}>
          <Siren size={14} /> Resolve
        </Button>
      </div>
    </div>
  )
}
