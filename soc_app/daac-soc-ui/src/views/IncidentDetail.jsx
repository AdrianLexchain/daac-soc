import { useState, useEffect } from 'react'
import { useParams, useNavigate, useLocation } from 'react-router-dom'
import { format, formatDistanceToNow } from 'date-fns'
import { ArrowLeft, Link2, ChevronDown, ChevronUp, Shield, Layers } from 'lucide-react'
import { api } from '../utils/api'
import { incidentTimelineQuery } from '../utils/queries'
import { detectSource, getSourceLabel } from '../utils/source'
import { SeverityBadge } from '../components/shared/SeverityBadge'
import { StatusPill } from '../components/shared/StatusPill'
import { EntityPill } from '../components/shared/EntityPill'
import TimelineEvent from '../components/incidents/TimelineEvent'
import { extractEntities } from '../utils/entities'
import { useIncidentState } from '../hooks/useIncidentState'

function safeFormat(ts, fmt) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (isNaN(d.getTime())) return '—'
  return format(d, fmt)
}

function safeDistance(ts) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (isNaN(d.getTime())) return '—'
  return formatDistanceToNow(d, { addSuffix: true })
}

// Group consecutive timeline events
function groupTimelineEvents(events, targetId) {
  const result = []
  let i = 0
  while (i < events.length) {
    const current = events[i]
    const sCurrent = current._source || current
    const ruleDesc = sCurrent.rule?.description || sCurrent.rule?.id
    const source = detectSource(current)

    let count = 1
    while (
      i + count < events.length &&
      ((events[i + count]._source || events[i + count]).rule?.description || (events[i + count]._source || events[i + count]).rule?.id) === ruleDesc &&
      detectSource(events[i + count]) === source
    ) {
      count++
    }

    if (count >= 2) {
      const groupEvents = events.slice(i, i + count)
      const hasHighlighted = groupEvents.some(e => e._id === targetId)
      result.push({
        isGroup: true,
        key: current._id,
        ruleDesc,
        source,
        events: groupEvents,
        isHighlighted: hasHighlighted
      })
      i += count
    } else {
      result.push({
        isGroup: false,
        key: current._id,
        event: current,
        isHighlighted: current._id === targetId
      })
      i++
    }
  }
  return result
}

function mapRiskToLevel(risk) {
  if (risk >= 8) return 15
  if (risk >= 5) return 11
  if (risk >= 3) return 7
  return 3
}

export default function IncidentDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const location = useLocation()
  const { getStatus } = useIncidentState()

  const [incident, setIncident] = useState(null)
  const [timeline, setTimeline] = useState([])
  const [isDsiemAlarm, setIsDsiemAlarm] = useState(false)
  const [loading, setLoading] = useState(true)
  const [relatedIncidents, setRelatedIncidents] = useState([])
  const [showRawJson, setShowRawJson] = useState(false)

  const docStatus = incident?._source?.status || 'open'
  const status = getStatus(id, docStatus)

  // Multi-level breadcrumbs
  const breadcrumbs = location.state?.breadcrumbs || [
    { label: 'Dashboard', path: '/' }
  ]

  useEffect(() => {
    setLoading(true)
    setIsDsiemAlarm(false)

    // Detect DSIEM alarm by ID pattern
    const isDsiemId = id && (id.startsWith('directive-') || id.includes(':alarm-'))

    if (isDsiemId) {
      // DSIEM alarm: fetch from siem_alarms-*
      setIsDsiemAlarm(true)
      api.getDocument('siem_alarms-*', id)
        .then(doc => {
          setIncident(doc)
          setTimeline([])
          setLoading(false)
        })
        .catch(err => {
          console.warn('DSIEM alarm fetch failed:', err.message)
          setIncident(null)
          setLoading(false)
        })
    } else {
      // Raw alert: fetch from wazuh-alerts-*
      api.getDocument('wazuh-alerts-*', id)
        .then(doc => {
          setIncident(doc)
          if (doc) return api.search('wazuh-alerts-*', incidentTimelineQuery(doc))
          return { hits: { hits: [] } }
        })
        .then(tl => { setTimeline(tl.hits?.hits || []); setLoading(false) })
        .catch(e => { console.error(e); setLoading(false) })
    }
  }, [id])

  // Fetch related DSIEM alarms (sharing same entities within 7 days)
  useEffect(() => {
    if (!incident || !isDsiemAlarm) return
    const s = incident._source
    const ips = [...(s.src_ips || []), ...(s.dst_ips || [])]
    if (ips.length === 0) return
    api.searchAlarms({
      size: 10,
      sort: [{ updated_at: { order: 'desc' } }],
      query: {
        bool: {
          must: [{ range: { updated_at: { gte: 'now-7d' } } }],
          must_not: [{ term: { 'alarm_id.keyword': s.alarm_id } }],
          should: [
            { terms: { 'src_ips.keyword': ips } },
            { terms: { 'dst_ips.keyword': ips } }
          ],
          minimum_should_match: 1
        }
      }
    })
      .then(res => setRelatedIncidents(res.hits?.hits || []))
      .catch(() => setRelatedIncidents([]))
  }, [incident, isDsiemAlarm])

  if (loading) return <div className="loading">Loading incident...</div>
  if (!incident) return <div className="loading">Incident not found</div>

  const s = incident._source

  // Build entities based on mode
  let entities = []
  if (isDsiemAlarm) {
    entities = [
      ...(s.src_ips || []).map(v => ({ type: 'ip', value: v })),
      ...(s.dst_ips || []).map(v => ({ type: 'ip', value: v })),
      ...(s.networks || []).map(v => ({ type: 'host', value: v }))
    ]
  } else {
    entities = extractEntities(s)
  }

  const displayTitle = isDsiemAlarm ? s.name : s.rule?.description
  const displaySeverity = isDsiemAlarm ? mapRiskToLevel(s.risk) : s.rule?.level
  const displayTime = isDsiemAlarm
    ? `${safeFormat(s.started_at, 'yyyy-MM-dd HH:mm')} → ${safeFormat(s.updated_at, 'HH:mm')}`
    : safeFormat(s.timestamp, 'yyyy-MM-dd HH:mm:ss')

  // Prepare breadcrumbs forward state
  const currentLabel = isDsiemAlarm ? (s.alarm_id || id.slice(-12)) : `Alert ${id.slice(-8)}`
  const updatedBreadcrumbs = [
    ...breadcrumbs.filter(b => b.path !== location.pathname),
    { label: currentLabel, path: location.pathname }
  ]

  // Group events in the timeline when count >= 3
  const groupedTimeline = groupTimelineEvents(timeline, id)

  return (
    <div className="incident-detail">
      {/* Breadcrumb */}
      <div className="breadcrumb">
        {breadcrumbs.map((b, index) => (
          <span key={b.path + index}>
            <button className="breadcrumb-link" onClick={() => navigate(b.path, { state: { breadcrumbs: breadcrumbs.slice(0, index) } })}>
              {b.label}
            </button>
            <span className="breadcrumb-sep">&gt;</span>
          </span>
        ))}
        <span className="breadcrumb-current">{currentLabel}</span>
      </div>

      {/* Header */}
      <div className="incident-header panel">
        <div className="incident-header-top">
          <SeverityBadge level={displaySeverity} />
          <h1 className="incident-title-large">{displayTitle}</h1>
        </div>
        <div className="incident-meta">
          {isDsiemAlarm && (
            <>
              <span>Risk: {s.risk} ({s.risk_class})</span>
              <span>{s.kingdom} / {s.category}</span>
              <span>{(s.rules || []).length} stages</span>
              <span>Status: {s.status || 'open'}</span>
            </>
          )}
          {!isDsiemAlarm && (
            <>
              <span>Rule {s.rule?.id}</span>
              <span>Source: {getSourceLabel(detectSource(incident))}</span>
              <span>Agent: {s.agent?.name || '—'}</span>
            </>
          )}
          <span>{displayTime}</span>
          <span>{safeDistance(isDsiemAlarm ? s.updated_at : s.timestamp)}</span>
        </div>
        <div className="incident-actions">
          <StatusPill incidentId={id} currentStatus={status} />
          <button className="btn-action" onClick={() => navigate(-1)}><ArrowLeft size={14} /> Back</button>
          <button className="btn-action" onClick={() => navigator.clipboard.writeText(window.location.href)}><Link2 size={14} /> Copy Link</button>
        </div>
      </div>

      {/* Three panels */}
      <div className="detail-grid">
        <div className="detail-left panel">
          <div className="panel-title">Affected Entities</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {entities.map(e => (
              <EntityPill
                key={`${e.type}-${e.value}`}
                type={e.type}
                value={e.value}
                onClick={() => navigate(`/entity/${e.type}/${encodeURIComponent(e.value)}`, { state: { breadcrumbs: updatedBreadcrumbs } })}
              />
            ))}
          </div>

          {isDsiemAlarm && (s.rules || []).length > 0 && (
            <>
              <div className="panel-title" style={{ marginTop: 16 }}>Directive Stages</div>
              {(s.rules || []).map((rule, i) => (
                <div key={i} className="detail-rule" style={{ fontSize: 12, marginBottom: 6, padding: '4px 6px', borderLeft: `3px solid ${rule.status === 'finished' ? 'var(--sev-high)' : rule.status === 'started' ? 'var(--sev-medium)' : 'var(--border-default)'}` }}>
                  <div style={{ fontWeight: 600 }}>Stage {rule.stage}: {rule.name}</div>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                    plugin_id: {rule.plugin_id} / sid: {rule.plugin_sid} — {rule.status}
                  </div>
                </div>
              ))}
            </>
          )}

          {!isDsiemAlarm && (
            <>
              <div className="panel-title" style={{ marginTop: 16 }}>Rule Detail</div>
              <div className="detail-rule">{s.rule?.description}</div>
              <div className="detail-groups">Groups: {s.rule?.groups?.join(', ') || '—'}</div>
            </>
          )}
        </div>

        <div className="detail-center panel">
          <div className="panel-title">{isDsiemAlarm ? 'Directive Rule Stages' : `Event Timeline (${timeline.length})`}</div>
          {isDsiemAlarm && (
            <div className="correlation-evidence">
              <span className="correlation-label">Correlated on:</span>
              {(s.src_ips || []).slice(0, 3).map(ip => (
                <span key={ip} className="mini-pill ent-ip">{ip}</span>
              ))}
              {(s.dst_ips || []).slice(0, 3).map(ip => (
                <span key={ip} className="mini-pill ent-ip">{ip}</span>
              ))}
              {(s.networks || []).slice(0, 2).map(n => (
                <span key={n} className="mini-pill ent-host">{n}</span>
              ))}
            </div>
          )}
          {isDsiemAlarm ? (
            <div className="timeline">
              {(s.rules || []).map((rule, i) => (
                <div key={i} style={{
                  display: 'flex', alignItems: 'center', gap: 12, padding: '10px 12px',
                  borderLeft: `4px solid ${rule.status === 'finished' ? 'var(--sev-high)' : rule.status === 'started' ? '#f0ad4e' : 'var(--border-default)'}`,
                  background: 'var(--bg-elevated)', marginBottom: 6, borderRadius: 4
                }}>
                  <div style={{ width: 28, height: 28, borderRadius: '50%', background: rule.status === 'finished' ? 'var(--sev-high)' : rule.status === 'started' ? '#f0ad4e' : 'var(--bg-surface)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 12, fontWeight: 700, color: '#fff', flexShrink: 0 }}>
                    {rule.stage}
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>{rule.name}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                      plugin_id: {rule.plugin_id} | sid: {rule.plugin_sid} | occurrence: {rule.occurrence}
                    </div>
                  </div>
                  <div style={{
                    fontSize: 10, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.05em',
                    color: rule.status === 'finished' ? 'var(--sev-high)' : rule.status === 'started' ? '#f0ad4e' : 'var(--text-muted)'
                  }}>
                    {rule.status}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <>
              {timeline.length === 0 ? (
                <div className="timeline-empty">
                  <div className="timeline-empty-title">No related events found</div>
                  <div className="timeline-empty-desc">
                    No other events matched this alert's entities within the ±30 minute window. Try investigating the individual entities below.
                  </div>
                </div>
              ) : (
                <div className="timeline">
                  {groupedTimeline.map(item => (
                    <TimelineEvent key={item.key} item={item} isHighlighted={item.isHighlighted} />
                  ))}
                </div>
              )}
            </>
          )}
        </div>

        <div className="detail-right panel">
          <div className="panel-title">Incident Summary</div>

          {isDsiemAlarm ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                {s.alarm_id}
              </div>

              {/* Risk Score */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                <div className="summary-mini">
                  <Shield size={13} />
                  <div>
                    <div style={{ fontSize: 18, fontWeight: 700 }}>{s.risk}</div>
                    <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Risk ({s.risk_class})</div>
                  </div>
                </div>
                <div className="summary-mini">
                  <Layers size={13} />
                  <div>
                    <div style={{ fontSize: 18, fontWeight: 700 }}>{(s.rules || []).filter(r => r.status === 'finished').length}/{(s.rules || []).length}</div>
                    <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Stages Hit</div>
                  </div>
                </div>
              </div>

              <div>
                <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 4 }}>Kingdom</div>
                <div style={{ fontSize: 13 }}>{s.kingdom}</div>
              </div>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 4 }}>Category</div>
                <div style={{ fontSize: 13 }}>{s.category}</div>
              </div>

              <div>
                <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 4 }}>Time Range</div>
                <div style={{ fontSize: 12, fontFamily: 'var(--font-mono)' }}>
                  {safeFormat(s.started_at, 'MMM dd, HH:mm:ss')}
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>→ {safeFormat(s.updated_at, 'HH:mm:ss')}</div>
                <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{safeDistance(s.updated_at)}</div>
              </div>

              {/* Networks */}
              {(s.networks || []).length > 0 && (
                <div>
                  <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 4 }}>Networks</div>
                  <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                    {s.networks.map(n => <span key={n} className="source-badge">{n}</span>)}
                  </div>
                </div>
              )}
            </div>
          ) : (
            /* Non-correlated: show alert details */
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 2 }}>Rule</div>
                <div style={{ fontSize: 13, fontWeight: 500 }}>{s.rule?.description}</div>
                <div style={{ fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>ID: {s.rule?.id} | Level: {s.rule?.level}</div>
              </div>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 2 }}>Agent</div>
                <div style={{ fontSize: 13 }}>{s.agent?.name || '—'} ({s.agent?.id || '—'})</div>
              </div>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 2 }}>Groups</div>
                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                  {(s.rule?.groups || []).map(g => (
                    <span key={g} className="rule-group-tag">{g}</span>
                  ))}
                </div>
              </div>
              <div>
                <div style={{ fontSize: 10, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 2 }}>Timestamp</div>
                <div style={{ fontSize: 12, fontFamily: 'var(--font-mono)' }}>{safeFormat(s.timestamp, 'yyyy-MM-dd HH:mm:ss')}</div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Collapsible Raw JSON */}
      <div className="panel" style={{ marginTop: 16 }}>
        <button
          onClick={() => setShowRawJson(!showRawJson)}
          style={{ background: 'none', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, textTransform: 'uppercase', letterSpacing: '0.05em', fontWeight: 600, padding: 0 }}
        >
          {showRawJson ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          Raw JSON Document
        </button>
        {showRawJson && (
          <pre className="raw-json" style={{ marginTop: 10 }}>{JSON.stringify(s, null, 2)}</pre>
        )}
      </div>

      {/* Related DSIEM Alarms */}
      {isDsiemAlarm && relatedIncidents.length > 0 && (
        <div className="panel" style={{ marginTop: 16 }}>
          <div className="panel-title">Related DSIEM Alarms (past 7 days)</div>
          <table className="incident-table">
            <thead>
              <tr><th>Risk</th><th>Alarm ID</th><th>Directive</th><th>Kingdom</th><th>Status</th><th>Updated</th></tr>
            </thead>
            <tbody>
              {relatedIncidents.map(ri => {
                const rs = ri._source
                return (
                  <tr key={ri._id} className="clickable" onClick={() => navigate(`/incident/${rs.alarm_id}`)}>
                    <td><SeverityBadge level={mapRiskToLevel(rs.risk)} /></td>
                    <td style={{ fontFamily: 'monospace', fontSize: 11 }}>{rs.alarm_id}</td>
                    <td style={{ fontWeight: 500 }}>{rs.name}</td>
                    <td>{rs.kingdom}</td>
                    <td><StatusPill incidentId={rs.alarm_id} currentStatus={rs.status || 'open'} /></td>
                    <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{safeDistance(rs.updated_at)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
