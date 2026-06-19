import { useNavigate } from 'react-router-dom'
import { formatDistanceToNow } from 'date-fns'
import { SeverityBadge } from '../shared/SeverityBadge'
import { StatusPill } from '../shared/StatusPill'
import { EntityPill } from '../shared/EntityPill'
import { detectSource, getSourceLabel } from '../../utils/source'
import { extractEntities } from '../../utils/entities'
import './IncidentRow.css'

function getSeverityName(level) {
  return level >= 15 ? 'critical' : level >= 11 ? 'high' : level >= 7 ? 'medium' : level >= 4 ? 'low' : 'info'
}

function safeDate(ts) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (isNaN(d.getTime())) return '—'
  return formatDistanceToNow(d, { addSuffix: true })
}

export default function IncidentRow({ incident, status }) {
  const navigate = useNavigate()
  const s = incident._source
  const entities = extractEntities(s)

  return (
    <tr className={`incident-row sev-${getSeverityName(s.rule?.level)}`}
        onClick={() => navigate(`/incident/${incident._id}`)}>
      <td className="col-sev"><SeverityBadge level={s.rule?.level} /></td>
      <td className="col-title">
        <span className="incident-title">{s.rule?.description}</span>
        <span className="incident-rule-id">Rule {s.rule?.id}</span>
      </td>
      <td className="col-entities">
        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
          {entities.map(e => (
            <EntityPill key={e.value} type={e.type} value={e.value}
              onClick={(ev) => { ev.stopPropagation(); navigate(`/entity/${e.type}/${encodeURIComponent(e.value)}`) }}
            />
          ))}
        </div>
      </td>
      <td className="col-source">{getSourceLabel(detectSource(incident))}</td>
      <td className="col-time">{safeDate(s.timestamp)}</td>
      <td className="col-status" onClick={e => e.stopPropagation()}>
        <StatusPill incidentId={incident._id} currentStatus={status} />
      </td>
    </tr>
  )
}
