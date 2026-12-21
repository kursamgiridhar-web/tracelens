import { useMemo, useState } from 'react'
import { BellRing, ChevronRight, Search } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Card } from '@/components/ui/card'
import { ScrollArea } from '@/components/ui/scroll-area'
import { alerts } from '@/data/mockIncident'
import type { AlertItem } from '@/types/incident'

type AlertFilter = 'all' | 'critical' | 'correlated'

function severityClass(severity: AlertItem['severity']) {
  return severity === 'SEV-1' ? 'severity-critical' : severity === 'SEV-2' ? 'severity-high' : 'severity-low'
}

export function AlertQueueSidebar() {
  const [filter, setFilter] = useState<AlertFilter>('all')
  const [search, setSearch] = useState('')
  const [selectedId, setSelectedId] = useState(alerts[0]?.id ?? '')
  const visibleAlerts = useMemo(() => alerts.filter((alert) => {
    const matchesFilter = filter === 'all' || (filter === 'critical' ? alert.severity === 'SEV-1' : alert.status === 'correlated')
    const query = search.trim().toLowerCase()
    return matchesFilter && (!query || `${alert.title} ${alert.service} ${alert.source}`.toLowerCase().includes(query))
  }), [filter, search])

  return (
    <Card className="panel-card alert-panel">
      <div className="panel-heading">
        <div className="panel-title"><span className="panel-icon alert-icon"><BellRing size={15} /></span><div><h2>Alert queue</h2><p>Active &amp; correlated signals</p></div></div>
        <Badge variant="outline" className="count-badge">{alerts.length} TOTAL</Badge>
      </div>
      <label className="alert-search">
        <Search size={14} />
        <input aria-label="Filter alerts" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Filter alerts..." />
        <kbd>/</kbd>
      </label>
      <div className="filter-row" role="group" aria-label="Filter alert status">
        {(['all', 'critical', 'correlated'] as const).map((value) => (
          <button key={value} className={`filter-chip ${filter === value ? 'selected' : ''}`} onClick={() => setFilter(value)} aria-pressed={filter === value}>
            {value === 'all' ? 'All' : value === 'critical' ? 'Critical' : 'Correlated'}
            {value === 'critical' && <span className="filter-count">{alerts.filter((alert) => alert.severity === 'SEV-1').length}</span>}
          </button>
        ))}
      </div>
      <ScrollArea className="alert-list-scroll">
        <div className="alert-list">
          {visibleAlerts.map((alert) => (
            <button key={alert.id} className={`alert-item ${selectedId === alert.id ? 'selected' : ''}`} onClick={() => setSelectedId(alert.id)} aria-pressed={selectedId === alert.id}>
              <span className={`severity-rail ${severityClass(alert.severity)}`} />
              <span className="alert-item-body">
                <span className="alert-item-top"><Badge className={`alert-severity ${severityClass(alert.severity)}`}>{alert.severity}</Badge><time className="tabular-nums">{alert.timestamp}</time></span>
                <b>{alert.title}</b>
                <span className="alert-service">{alert.service} <span>·</span> {alert.source}</span>
                <span className="alert-detail">{alert.detail}</span>
              </span>
              <ChevronRight className="alert-chevron" size={14} />
            </button>
          ))}
          {visibleAlerts.length === 0 && <p className="empty-alerts">No alerts match this filter.</p>}
        </div>
      </ScrollArea>
      <div className="panel-foot"><span><i className="status-dot red" /> {alerts.filter((alert) => alert.status === 'active').length} firing</span><span>Updated <time className="tabular-nums">14:32:20</time></span></div>
    </Card>
  )
}
