import { useState } from 'react'
import { format } from 'date-fns'
import { SeverityDot } from '../shared/SeverityBadge'
import { detectSource, getSourceLabel } from '../../utils/source'
import { extractEntities } from '../../utils/entities'

function safeFormat(ts, fmt) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (isNaN(d.getTime())) return '—'
  return format(d, fmt)
}

export default function TimelineEvent({ item, isHighlighted }) {
  const [expanded, setExpanded] = useState(false)
  const [subExpanded, setSubExpanded] = useState({})

  if (item.isGroup) {
    const { ruleDesc, source, events } = item
    const firstEvent = events[0]
    const sFirst = firstEvent._source
    const displayTime = `${safeFormat(events[0]._source.timestamp, 'HH:mm:ss')} — ${safeFormat(events[events.length - 1]._source.timestamp, 'HH:mm:ss')}`
    // Extract most common source IP from the group for display
    const ipCounts = {}
    events.forEach(e => {
      const sip = (e._source || e).data?.srcip || (e._source || e).data?.win?.eventdata?.IpAddress
      if (sip) ipCounts[sip] = (ipCounts[sip] || 0) + 1
    })
    const topIp = Object.entries(ipCounts).sort((a, b) => b[1] - a[1])[0]?.[0]

    const toggleSubExpanded = (idx, e) => {
      e.stopPropagation()
      setSubExpanded(prev => ({ ...prev, [idx]: !prev[idx] }))
    }

    return (
      <div className={`timeline-event group ${item.isHighlighted ? 'highlighted' : ''} src-${source}`}>
        <div className="timeline-event-header" onClick={() => setExpanded(!expanded)}>
          <span className="tev-time">{displayTime}</span>
          <span className={`tev-source src-${source}`}>{getSourceLabel(source).toUpperCase()}</span>
          <SeverityDot level={sFirst.rule?.level} />
          <span className="tev-desc">{ruleDesc || sFirst.rule?.description}</span>
          {topIp && <span className="tev-ip">from {topIp}</span>}
          <span className="tev-count-badge">× {events.length}</span>
          <span className="tev-expand">{expanded ? '▲' : '▼'}</span>
        </div>
        {expanded && (
          <div className="timeline-event-group-details">
            {events.map((evt, idx) => {
              const sEvt = evt._source
              const evEntities = extractEntities(sEvt)
              const isSubHighlighted = evt._id === firstEvent._id || evt._id === item.key
              return (
                <div key={evt._id} className={`timeline-sub-event ${isSubHighlighted ? 'sub-highlighted' : ''}`}>
                  <div className="timeline-sub-event-header" onClick={(e) => toggleSubExpanded(idx, e)}>
                    <span className="tev-time-sub">{safeFormat(sEvt.timestamp, 'HH:mm:ss')}</span>
                    <div className="tev-entities-inline">
                      {evEntities.slice(0, 3).map(ent => (
                        <span key={ent.value} className={`mini-pill ent-${ent.type}`}>
                          {ent.value}
                        </span>
                      ))}
                    </div>
                    <span className="tev-sub-expand">{subExpanded[idx] ? 'hide raw' : 'show raw'}</span>
                  </div>
                  {subExpanded[idx] && (
                    <div className="timeline-event-raw">
                      <pre>{JSON.stringify(sEvt.data, null, 2)}</pre>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>
    )
  }

  // Single event rendering
  const { event } = item
  const s = event._source
  const source = detectSource(event)
  const evEntities = extractEntities(s)

  return (
    <div className={`timeline-event ${isHighlighted ? 'highlighted' : ''} src-${source}`}>
      <div className="timeline-event-header" onClick={() => setExpanded(!expanded)}>
        <span className="tev-time">{safeFormat(s.timestamp, 'HH:mm:ss')}</span>
        <span className={`tev-source src-${source}`}>{getSourceLabel(source).toUpperCase()}</span>
        <span className="tev-rule-id">Rule {s.rule?.id}</span>
        <SeverityDot level={s.rule?.level} />
        <span className="tev-desc">{s.rule?.description}</span>
        <div className="tev-entities-inline" onClick={e => e.stopPropagation()}>
          {evEntities.slice(0, 3).map(ent => (
            <span key={ent.value} className={`mini-pill ent-${ent.type}`}>
              {ent.value}
            </span>
          ))}
        </div>
        <span className="tev-expand">{expanded ? '▲' : '▼'}</span>
      </div>
      {expanded && (
        <div className="timeline-event-raw">
          <pre>{JSON.stringify(s.data, null, 2)}</pre>
        </div>
      )}
    </div>
  )
}
