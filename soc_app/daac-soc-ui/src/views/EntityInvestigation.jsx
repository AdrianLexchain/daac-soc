import { useState, useEffect } from 'react'
import { useParams, useNavigate, useLocation } from 'react-router-dom'
import { format, formatDistanceToNow } from 'date-fns'
import { ArrowLeft, User, Network, ShieldAlert, Calendar, ShieldCheck } from 'lucide-react'
import TimeRangePicker from '../components/layout/TimeRangePicker'
import { api } from '../utils/api'
import { entityTimelineQuery, alarmEntityQuery } from '../utils/queries'
import { SeverityBadge } from '../components/shared/SeverityBadge'
import { StatusPill } from '../components/shared/StatusPill'
import { EntityPill } from '../components/shared/EntityPill'
import { detectSource, getSourceLabel } from '../utils/source'
import { extractEntities, extractRelatedEntities } from '../utils/entities'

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

export default function EntityInvestigation() {
  const { type, value } = useParams()
  const navigate = useNavigate()
  const location = useLocation()
  
  const [timeRange, setTimeRange] = useState('now-24h')
  const [events, setEvents] = useState([])
  const [counts, setCounts] = useState({})
  const [sourceBreakdown, setSourceBreakdown] = useState({})
  const [loading, setLoading] = useState(true)
  const [firstSeen, setFirstSeen] = useState(null)
  const [lastSeen, setLastSeen] = useState(null)
  const [entityAlarms, setEntityAlarms] = useState([])

  // Multi-level Breadcrumbs (Phase 5)
  const breadcrumbs = location.state?.breadcrumbs || [
    { label: 'Dashboard', path: '/' }
  ]

  const decodedValue = decodeURIComponent(value)
  const currentLabel = `${type.toUpperCase()}: ${decodedValue}`

  useEffect(() => { refresh() }, [type, value, timeRange])

  // Fetch DSIEM alarms for this entity
  useEffect(() => {
    api.searchAlarms(alarmEntityQuery(type, decodedValue, timeRange))
      .then(res => setEntityAlarms(res.hits?.hits || []))
      .catch(() => setEntityAlarms([]))
  }, [type, value, timeRange])

  const refresh = async () => {
    setLoading(true)
    try {
      const data = await api.search('wazuh-alerts-*', entityTimelineQuery(type, decodedValue, timeRange))
      const hits = data.hits?.hits || []
      setEvents(hits)
      
      setCounts({
        total: hits.length,
        critical: hits.filter(e => e._source.rule?.level >= 15).length,
        high: hits.filter(e => e._source.rule?.level >= 11 && e._source.rule?.level < 15).length,
        medium: hits.filter(e => e._source.rule?.level >= 7 && e._source.rule?.level < 11).length
      })

      // First Seen / Last Seen (U13)
      const validTimestamps = hits.map(e => {
        const ts = e._source?.timestamp
        if (!ts) return null
        const d = new Date(ts)
        return isNaN(d.getTime()) ? null : d.getTime()
      }).filter(t => t !== null)
      if (validTimestamps.length > 0) {
        setFirstSeen(new Date(Math.min(...validTimestamps)))
        setLastSeen(new Date(Math.max(...validTimestamps)))
      } else {
        setFirstSeen(null)
        setLastSeen(null)
      }

      // Source breakdown
      const sb = {}
      hits.forEach(e => {
        const src = detectSource(e)
        sb[src] = (sb[src] || 0) + 1
      })
      setSourceBreakdown(sb)
    } catch (e) { console.error(e) }
    setLoading(false)
  }

  // Related Entities calculation (U5)
  const related = extractRelatedEntities(events, type, decodedValue)

  // Prepare breadcrumbs forward state
  const updatedBreadcrumbs = [
    ...breadcrumbs.filter(b => b.path !== location.pathname),
    { label: currentLabel, path: location.pathname }
  ]

  return (
    <div className="entity-investigation">
      {/* Breadcrumb (Phase 5) */}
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

      {/* Entity Header */}
      <div className="panel entity-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <h1 style={{ margin: 0 }}><EntityPill type={type} value={decodedValue} /></h1>
        </div>
        <div className="entity-meta-dates">
          {firstSeen && (
            <div className="meta-date-item">
              <Calendar size={14} />
              <span>First Seen: {format(firstSeen, 'yyyy-MM-dd HH:mm:ss')}</span>
            </div>
          )}
          {lastSeen && (
            <div className="meta-date-item">
              <Calendar size={14} />
              <span>Last Seen: {format(lastSeen, 'yyyy-MM-dd HH:mm:ss')}</span>
            </div>
          )}
        </div>
        <div className="entity-stats">
          <div className="entity-stat-badge total"><span>{counts.total}</span> events</div>
          <div className="entity-stat-badge critical"><span>{counts.critical}</span> critical</div>
          <div className="entity-stat-badge high"><span>{counts.high}</span> high</div>
          <div className="entity-stat-badge medium"><span>{counts.medium}</span> medium</div>
          <div className="entity-stat-badge" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border-default)' }}>
            <span>{entityAlarms.length}</span> DSIEM alarms
          </div>
        </div>
      </div>

      <div className="dashboard-toolbar">
        <TimeRangePicker value={timeRange} onChange={setTimeRange} />
        <button className="btn-action" onClick={() => navigate(-1)}><ArrowLeft size={14} /> Back</button>
      </div>

      <div className="entity-investigate-grid">
        {/* Left Side: Related Entities Panel */}
        <div className="entity-left panel">
          <div className="panel-title">Related Entities</div>
          <p className="section-help-text">Other entities detected in the same logs as this {type}.</p>
          
          {loading ? <div className="loading">Analyzing connections...</div> : (
            <div className="related-sections">
              {/* Related IPs */}
              <div className="related-type-group">
                <div className="type-group-header"><Network size={14} /> <span>IP Addresses</span></div>
                {related.ips.length === 0 ? <p className="no-ents">None detected</p> : (
                  <div className="related-pills-list">
                    {related.ips.map(({ value: val, count }) => (
                      <div key={val} className="related-pill-wrapper">
                        <EntityPill 
                          type="ip" 
                          value={val} 
                          onClick={() => navigate(`/entity/ip/${encodeURIComponent(val)}`, { state: { breadcrumbs: updatedBreadcrumbs } })}
                        />
                        <span className="related-pill-count">({count})</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Related Users */}
              <div className="related-type-group">
                <div className="type-group-header"><User size={14} /> <span>User Accounts</span></div>
                {related.users.length === 0 ? <p className="no-ents">None detected</p> : (
                  <div className="related-pills-list">
                    {related.users.map(({ value: val, count }) => (
                      <div key={val} className="related-pill-wrapper">
                        <EntityPill 
                          type="user" 
                          value={val} 
                          onClick={() => navigate(`/entity/user/${encodeURIComponent(val)}`, { state: { breadcrumbs: updatedBreadcrumbs } })}
                        />
                        <span className="related-pill-count">({count})</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Related Hosts */}
              <div className="related-type-group">
                <div className="type-group-header"><ShieldCheck size={14} /> <span>Hostnames</span></div>
                {related.hosts.length === 0 ? <p className="no-ents">None detected</p> : (
                  <div className="related-pills-list">
                    {related.hosts.map(({ value: val, count }) => (
                      <div key={val} className="related-pill-wrapper">
                        <EntityPill 
                          type="host" 
                          value={val} 
                          onClick={() => navigate(`/entity/host/${encodeURIComponent(val)}`, { state: { breadcrumbs: updatedBreadcrumbs } })}
                        />
                        <span className="related-pill-count">({count})</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Center: Unified Timeline Table & Source Breakdown */}
        <div className="entity-center-right">
          {/* Source Breakdown */}
          {Object.keys(sourceBreakdown).length > 0 && (
            <div className="source-breakdown panel">
              <div className="panel-title">Source Breakdown</div>
              <div className="breakdown-bars">
                {Object.entries(sourceBreakdown).map(([src, count]) => (
                  <div key={src} className="breakdown-item">
                    <span className="breakdown-label">{getSourceLabel(src)}</span>
                    <div className="breakdown-bar-bg">
                      <div className="breakdown-bar-fill" style={{ width: `${(count / counts.total) * 100}%` }} />
                    </div>
                    <span className="breakdown-count">{count}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* DSIEM Alarms Panel */}
          {entityAlarms.length > 0 && (
            <div className="panel">
              <div className="panel-title">DSIEM Alarms ({entityAlarms.length})</div>
              <table className="incident-table">
                <thead>
                  <tr>
                    <th>Risk</th>
                    <th>Directive</th>
                    <th>Kingdom</th>
                    <th>Stages</th>
                    <th>Status</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {entityAlarms.map(alarm => {
                    const as = alarm._source
                    const riskLevel = as.risk >= 8 ? 15 : as.risk >= 5 ? 11 : as.risk >= 3 ? 7 : 3
                    const stagesDone = (as.rules || []).filter(r => r.status === 'finished').length
                    return (
                      <tr key={alarm._id} className="clickable" onClick={() => navigate(`/incident/${as.alarm_id}`)}>
                        <td><SeverityBadge level={riskLevel} /></td>
                        <td style={{ fontWeight: 500 }}>{as.title || as.name}</td>
                        <td style={{ fontSize: 11 }}>{as.kingdom}</td>
                        <td>{stagesDone}/{(as.rules || []).length}</td>
                        <td><StatusPill incidentId={as.alarm_id} currentStatus={as.status || 'open'} /></td>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{safeDistance(as.updated_at)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Unified Events Feed */}
          <div className="panel">
            <div className="panel-title">Unified Timeline ({events.length})</div>
            {loading ? <div className="loading">Loading timeline...</div> : (
              <table className="incident-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Source</th>
                    <th>Rule ID</th>
                    <th>Description</th>
                    <th>Other Entities</th>
                    <th>Sev</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map(e => {
                    const s = e._source
                    const evEntities = extractEntities(s)
                    return (
                      <tr key={e._id} className="clickable" onClick={() => navigate(`/incident/${e._id}`, { state: { breadcrumbs: updatedBreadcrumbs } })}>
                        <td className="col-time">{safeFormat(s.timestamp, 'yyyy-MM-dd HH:mm:ss')}</td>
                        <td>{getSourceLabel(detectSource(e))}</td>
                        <td>{s.rule?.id}</td>
                        <td style={{ fontWeight: 500 }}>{s.rule?.description}</td>
                        <td onClick={ev => ev.stopPropagation()}>
                          <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                            {evEntities
                              .filter(ent => ent.value.toLowerCase() !== decodedValue.toLowerCase())
                              .slice(0, 2)
                              .map(ent => (
                                <EntityPill
                                  key={ent.value}
                                  type={ent.type}
                                  value={ent.value}
                                  onClick={() => navigate(`/entity/${ent.type}/${encodeURIComponent(ent.value)}`, { state: { breadcrumbs: updatedBreadcrumbs } })}
                                />
                              ))
                            }
                          </div>
                        </td>
                        <td><SeverityBadge level={s.rule?.level} /></td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>

      </div>
    </div>
  )
}
