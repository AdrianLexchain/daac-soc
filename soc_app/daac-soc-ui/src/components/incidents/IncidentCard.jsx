import { useNavigate } from 'react-router-dom'
import { format } from 'date-fns'
import { SeverityBadge } from '../shared/SeverityBadge'
import { StatusPill } from '../shared/StatusPill'
import { EntityPill } from '../shared/EntityPill'

function safeFormat(ts, fmt) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (isNaN(d.getTime())) return '—'
  return format(d, fmt)
}

function mapRiskToLevel(risk) {
  if (risk >= 8) return 15  // critical
  if (risk >= 5) return 11  // high
  if (risk >= 3) return 7   // medium
  return 3                  // low
}

export default function IncidentCard({ incident, status }) {
  const navigate = useNavigate()
  const s = incident._source || incident

  const entities = [
    ...(s.src_ips || []).slice(0, 2).map(v => ({ type: 'ip', value: v })),
    ...(s.dst_ips || []).slice(0, 1).map(v => ({ type: 'ip', value: v }))
  ]
  const totalIps = (s.src_ips?.length || 0) + (s.dst_ips?.length || 0)
  const extraCount = totalIps - entities.length
  const stagesDone = (s.rules || []).filter(r => r.status === 'finished').length
  const stagesTotal = (s.rules || []).length

  return (
    <tr className="clickable" onClick={() => navigate(`/incident/${s.alarm_id || incident._id}`)}>
      <td><SeverityBadge level={mapRiskToLevel(s.risk)} /></td>
      <td>
        <div style={{ fontWeight: 600 }}>{s.title || s.name}</div>
        <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{s.kingdom} / {s.category}</div>
      </td>
      <td>
        <span className="alert-count-badge">{stagesTotal} stages</span>
      </td>
      <td>
        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
          {entities.map(e => <EntityPill key={e.value} type={e.type} value={e.value} />)}
          {extraCount > 0 && <span className="entity-more">+{extraCount}</span>}
        </div>
      </td>
      <td>
        <span className="source-badge">{s.kingdom}</span>
      </td>
      <td>
        <span className="kill-chain-badge">{stagesDone}/{stagesTotal} stages hit</span>
      </td>
      <td>
        <div style={{ fontSize: 12 }}>{safeFormat(s.updated_at, 'HH:mm')}</div>
        <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{safeFormat(s.started_at, 'MMM dd')}</div>
      </td>
      <td><StatusPill incidentId={s.alarm_id || incident._id} currentStatus={status || s.status || 'open'} /></td>
    </tr>
  )
}
