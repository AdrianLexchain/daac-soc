#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# SeverityBadge.jsx
cat > src/components/shared/SeverityBadge.jsx << 'EOF'
export function SeverityBadge({ level }) {
  const name = level >= 15 ? 'critical' : level >= 11 ? 'high' : level >= 7 ? 'medium' : level >= 4 ? 'low' : 'info'
  const labels = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' }
  const colors = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)', info: 'var(--sev-info)' }
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', padding: '2px 8px', borderRadius: '12px', fontSize: '11px', fontWeight: 700, background: colors[name] + '20', color: colors[name], letterSpacing: '0.05em' }}>
      <span className="sev-dot" style={{ background: colors[name] }} />{labels[name]}
    </span>
  )
}
export function SeverityDot({ level }) {
  const name = level >= 15 ? 'critical' : level >= 11 ? 'high' : level >= 7 ? 'medium' : level >= 4 ? 'low' : 'info'
  return <span className={`sev-dot ${name}`} />
}
EOF

# StatusPill.jsx
cat > src/components/shared/StatusPill.jsx << 'EOF'
import { useState } from 'react'
import { useIncidentState } from '../../hooks/useIncidentState'
import './StatusPill.css'

const STATUSES = ['open', 'investigating', 'closed']
const LABELS = { open: 'Open', investigating: 'Investigating', closed: 'Closed' }

export function StatusPill({ incidentId, currentStatus }) {
  const { setStatus, getStatus } = useIncidentState()
  const [open, setOpen] = useState(false)
  const status = currentStatus || getStatus(incidentId) || 'open'

  return (
    <div className="status-pill-wrapper">
      <button className={`status-pill ${status}`} onClick={(e) => { e.stopPropagation(); setOpen(!open) }}>
        {LABELS[status]} &#9662;
      </button>
      {open && (
        <div className="status-dropdown">
          {STATUSES.map(s => (
            <button key={s} className={`status-option ${s} ${s === status ? 'active' : ''}`}
              onClick={(e) => { e.stopPropagation(); setStatus(incidentId, s); setOpen(false) }}>{LABELS[s]}</button>
          ))}
        </div>
      )}
    </div>
  )
}
EOF

# StatusPill.css
cat > src/components/shared/StatusPill.css << 'EOF'
.status-pill-wrapper { position: relative; display: inline-block; }
.status-pill { display: flex; align-items: center; gap: 4px; padding: 4px 10px; border-radius: 12px; border: 1px solid transparent;
  font-size: 11px; font-weight: 600; font-family: var(--font-sans); cursor: pointer; transition: all 0.15s; min-width: 90px; justify-content: center; }
.status-pill.open { background: #f8514920; color: var(--status-open); border-color: #f8514930; }
.status-pill.investigating { background: #ffa65720; color: var(--status-investigating); border-color: #ffa65730; }
.status-pill.closed { background: #3fb95020; color: var(--status-closed); border-color: #3fb95030; }
.status-dropdown { position: absolute; top: 100%; right: 0; margin-top: 4px; background: var(--bg-elevated);
  border: 1px solid var(--border-default); border-radius: var(--radius-md); min-width: 130px;
  display: flex; flex-direction: column; z-index: 2000; box-shadow: 0 8px 24px rgba(0,0,0,0.4); }
.status-option { padding: 8px 12px; border: none; background: transparent; color: var(--text-secondary);
  font-size: 12px; text-align: left; cursor: pointer; transition: all 0.15s; }
.status-option:hover { background: var(--bg-hover); color: var(--text-primary); }
.status-option.active { font-weight: 600; color: var(--brand-primary); }
EOF

# EntityPill.jsx
cat > src/components/shared/EntityPill.jsx << 'EOF'
import { useNavigate } from 'react-router-dom'
import { Monitor, User, Globe } from 'lucide-react'
import './EntityPill.css'

const TYPE_CONFIG = { ip: { icon: Globe, className: 'entity-ip' }, user: { icon: User, className: 'entity-user' }, host: { icon: Monitor, className: 'entity-host' } }

export function EntityPill({ type, value, onClick }) {
  const navigate = useNavigate()
  const { icon: Icon, className } = TYPE_CONFIG[type] || TYPE_CONFIG.host

  const handleClick = (e) => {
    e.stopPropagation()
    if (onClick) { onClick(e); return }
    navigate(`/entity/${type}/${encodeURIComponent(value)}`)
  }

  return (
    <button className={`entity-pill ${className}`} onClick={handleClick} title={`Investigate ${value}`}>
      <Icon size={11} /><span>{value}</span>
    </button>
  )
}
EOF

# EntityPill.css
cat > src/components/shared/EntityPill.css << 'EOF'
.entity-pill { display: inline-flex; align-items: center; gap: 5px; padding: 3px 10px; border-radius: 20px; border: 1px solid transparent;
  font-size: 11px; font-weight: 600; font-family: var(--font-sans); cursor: pointer; transition: all 0.15s; white-space: nowrap; }
.entity-pill:hover { opacity: 0.85; transform: translateY(-1px); }
.entity-pill.entity-ip { background: #79c0ff20; color: var(--src-ad); border-color: #79c0ff30; }
.entity-pill.entity-user { background: #ffa65720; color: var(--sev-medium); border-color: #ffa65730; }
.entity-pill.entity-host { background: #3fb95020; color: var(--sev-low); border-color: #3fb95030; }
EOF

# IncidentRow.jsx
cat > src/components/incidents/IncidentRow.jsx << 'EOF'
import { useNavigate } from 'react-router-dom'
import { formatDistanceToNow } from 'date-fns'
import { SeverityBadge } from '../shared/SeverityBadge'
import { StatusPill } from '../shared/StatusPill'
import { EntityPill } from '../shared/EntityPill'
import './IncidentRow.css'

export default function IncidentRow({ incident, status }) {
  const navigate = useNavigate()
  const s = incident._source
  const entities = extractEntities(incident)

  return (
    <tr className={`incident-row sev-${getSeverityName(s['rule.level'])}`} onClick={() => navigate(`/incident/${incident._id}`)}>
      <td className="col-sev"><SeverityBadge level={s['rule.level']} /></td>
      <td className="col-title">
        <span className="incident-title">{s['rule.description']}</span>
        <span className="incident-rule-id">Rule {s['rule.id']}</span>
      </td>
      <td className="col-entities">
        {entities.map(e => (
          <EntityPill key={e.value} type={e.type} value={e.value}
            onClick={(ev) => { ev.stopPropagation(); navigate(`/entity/${e.type}/${encodeURIComponent(e.value)}`) }} />
        ))}
      </td>
      <td className="col-source">{s['agent.name'] || '—'}</td>
      <td className="col-time">{formatDistanceToNow(new Date(s['timestamp']), { addSuffix: true })}</td>
      <td className="col-status" onClick={e => e.stopPropagation()}><StatusPill incidentId={incident._id} currentStatus={status} /></td>
    </tr>
  )
}

function extractEntities(incident) {
  const s = incident._source
  const entities = []
  if (s['data.srcip']) entities.push({ type: 'ip', value: s['data.srcip'] })
  if (s['agent.ip']) entities.push({ type: 'ip', value: s['agent.ip'] })
  if (s['data.win.eventdata.targetUserName']) entities.push({ type: 'user', value: s['data.win.eventdata.targetUserName'] })
  if (s['data.win.eventdata.subjectUserName']) entities.push({ type: 'user', value: s['data.win.eventdata.subjectUserName'] })
  if (s['agent.name']) entities.push({ type: 'host', value: s['agent.name'] })
  return [...new Map(entities.map(e => [e.value, e])).values()]
}

function getSeverityName(level) {
  return level >= 15 ? 'critical' : level >= 11 ? 'high' : level >= 7 ? 'medium' : level >= 4 ? 'low' : 'info'
}
EOF

# IncidentRow.css
cat > src/components/incidents/IncidentRow.css << 'EOF'
.incident-row { cursor: pointer; transition: background 0.15s; border-bottom: 1px solid var(--border-muted); }
.incident-row:hover { background: var(--bg-hover); }
.incident-row td { padding: 10px 12px; vertical-align: middle; }
.col-sev { width: 80px; }
.col-title { min-width: 200px; }
.incident-title { display: block; color: var(--text-primary); font-weight: 500; font-size: 13px; }
.incident-rule-id { display: block; color: var(--text-muted); font-size: 11px; margin-top: 2px; }
.col-entities { min-width: 180px; }
.col-entities > * { margin: 2px; }
.col-source { color: var(--text-secondary); font-size: 12px; width: 100px; }
.col-time { color: var(--text-secondary); font-size: 12px; width: 100px; }
.col-status { width: 120px; text-align: right; }
EOF

# TimelineEvent.jsx
cat > src/components/incidents/TimelineEvent.jsx << 'EOF'
import { useState } from 'react'
import { format } from 'date-fns'
import { SeverityDot } from '../shared/SeverityBadge'

function detectSource(location) {
  if (!location) return 'wazuh'
  if (location.includes('WinEvtLog') || location.includes('Security')) return 'ad'
  if (location.includes('checkpoint') || location.includes('Check Point')) return 'checkpoint'
  if (location.includes('FortiGate') || location.includes('fortigate')) return 'fortigate'
  if (location.includes('Exchange') || location.includes('MSExchange')) return 'exchange'
  return 'wazuh'
}

export default function TimelineEvent({ event, isHighlighted }) {
  const [expanded, setExpanded] = useState(false)
  const s = event._source
  const source = detectSource(s.location)

  return (
    <div className={`timeline-event ${isHighlighted ? 'highlighted' : ''} src-${source}`}>
      <div className="timeline-event-header" onClick={() => setExpanded(!expanded)}>
        <span className="tev-time">{format(new Date(s['timestamp']), 'HH:mm:ss')}</span>
        <span className={`tev-source src-${source}`}>{source.toUpperCase()}</span>
        <span className="tev-rule-id">Rule {s['rule.id']}</span>
        <SeverityDot level={s['rule.level']} />
        <span className="tev-desc">{s['rule.description']}</span>
        <span className="tev-expand">{expanded ? '▲' : '▼'}</span>
      </div>
      {expanded && (
        <div className="timeline-event-raw"><pre>{JSON.stringify(s.data, null, 2)}</pre></div>
      )}
    </div>
  )
}
EOF

echo "Batch 5 done"
