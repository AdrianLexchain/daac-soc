#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# Dashboard.jsx
cat > src/views/Dashboard.jsx << 'EOF'
import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, BarChart, Bar } from 'recharts'
import TimeRangePicker from '../components/layout/TimeRangePicker'
import IncidentRow from '../components/incidents/IncidentRow'
import { api } from '../utils/api'
import { summaryCountsQuery, alertVolumeQuery, topSourceIPsQuery, topRuleCategoriesQuery, incidentFeedQuery } from '../utils/queries'
import { useIncidentState } from '../hooks/useIncidentState'

export default function Dashboard() {
  const [timeRange, setTimeRange] = useState('now-24h')
  const [counts, setCounts] = useState({})
  const [volume, setVolume] = useState([])
  const [topIPs, setTopIPs] = useState([])
  const [categories, setCategories] = useState([])
  const [incidents, setIncidents] = useState([])
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()
  const { getStatus } = useIncidentState()

  useEffect(() => { refresh() }, [timeRange])

  const refresh = async () => {
    setLoading(true)
    try {
      const [c, v, ips, cats, feed] = await Promise.all([
        api.search('wazuh-alerts-*', summaryCountsQuery(timeRange)),
        api.search('wazuh-alerts-*', alertVolumeQuery(timeRange)),
        api.search('wazuh-alerts-*', topSourceIPsQuery(timeRange)),
        api.search('wazuh-alerts-*', topRuleCategoriesQuery(timeRange)),
        api.search('wazuh-alerts-*', incidentFeedQuery(timeRange))
      ])
      const sev = c.aggregations?.by_severity?.buckets || []
      setCounts(Object.fromEntries(sev.map(b => [b.key, b.doc_count])))
      setVolume((v.aggregations?.over_time?.buckets || []).map(b => ({
        time: b.key_as_string,
        medium: b.by_level.buckets.find(x => x.key === 'medium')?.doc_count || 0,
        high: b.by_level.buckets.find(x => x.key === 'high')?.doc_count || 0,
        critical: b.by_level.buckets.find(x => x.key === 'critical')?.doc_count || 0
      })))
      setTopIPs((ips.aggregations?.top_ips?.buckets || []).map(b => ({ name: b.key, count: b.doc_count })))
      setCategories((cats.aggregations?.by_group?.buckets || []).map(b => ({ name: b.key, count: b.doc_count })))
      setIncidents(feed.hits?.hits || [])
    } catch (e) { console.error(e) }
    setLoading(false)
  }

  return (
    <div className="dashboard">
      <div className="summary-bar">
        {['critical','high','medium','low'].map(sev => (
          <button key={sev} className={`summary-badge ${sev}`} onClick={() => navigate('/', { state: { levelFilter: sev } })}>
            <span className="summary-count">{counts[sev] ?? 0}</span>
            <span className="summary-label">{sev}</span>
          </button>
        ))}
      </div>
      <div className="dashboard-toolbar">
        <TimeRangePicker value={timeRange} onChange={setTimeRange} />
        <button className="btn-refresh" onClick={refresh}>Refresh</button>
      </div>
      <div className="charts-row">
        <div className="panel chart-panel">
          <div className="panel-title">Alert Volume</div>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={volume}>
              <CartesianGrid strokeDasharray="3 3" stroke="#30363d" />
              <XAxis dataKey="time" tick={{ fill: '#8b949e', fontSize: 11 }} tickFormatter={v => v?.slice(11,16) || v} />
              <YAxis tick={{ fill: '#8b949e', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: '#161b22', border: '1px solid #30363d', color: '#e6edf3' }} />
              <Area type="monotone" dataKey="medium" stackId="1" stroke="#ffa657" fill="#ffa65740" />
              <Area type="monotone" dataKey="high" stackId="1" stroke="#ff7b72" fill="#ff7b7240" />
              <Area type="monotone" dataKey="critical" stackId="1" stroke="#f85149" fill="#f8514940" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div className="panel chart-panel">
          <div className="panel-title">Top Source IPs</div>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={topIPs} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="#30363d" />
              <XAxis type="number" tick={{ fill: '#8b949e', fontSize: 11 }} />
              <YAxis dataKey="name" type="category" width={100} tick={{ fill: '#8b949e', fontSize: 10 }} />
              <Tooltip contentStyle={{ background: '#161b22', border: '1px solid #30363d', color: '#e6edf3' }} />
              <Bar dataKey="count" fill="#388bfd" radius={[0,4,4,0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
      <div className="panel incident-feed-panel">
        <div className="panel-title">Incident Feed ({incidents.length})</div>
        {loading ? <div className="loading">Loading...</div> : (
          <table className="incident-table">
            <thead><tr><th>Sev</th><th>Title</th><th>Entities</th><th>Source</th><th>Time</th><th>Status</th></tr></thead>
            <tbody>
              {incidents.map(inc => <IncidentRow key={inc._id} incident={inc} status={getStatus(inc._id)} />)}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
EOF

# IncidentDetail.jsx
cat > src/views/IncidentDetail.jsx << 'EOF'
import { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { format, formatDistanceToNow } from 'date-fns'
import { ArrowLeft } from 'lucide-react'
import { api } from '../utils/api'
import { incidentTimelineQuery } from '../utils/queries'
import { SeverityBadge } from '../components/shared/SeverityBadge'
import { StatusPill } from '../components/shared/StatusPill'
import { EntityPill } from '../components/shared/EntityPill'
import TimelineEvent from '../components/incidents/TimelineEvent'

export default function IncidentDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [incident, setIncident] = useState(null)
  const [timeline, setTimeline] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    setLoading(true)
    api.getDocument('wazuh-alerts-*', id)
      .then(doc => {
        setIncident(doc)
        return api.search('wazuh-alerts-*', incidentTimelineQuery(doc))
      })
      .then(tl => { setTimeline(tl.hits?.hits || []); setLoading(false) })
      .catch(e => { console.error(e); setLoading(false) })
  }, [id])

  if (loading) return <div className="loading">Loading incident...</div>
  if (!incident) return <div className="loading">Incident not found</div>

  const s = incident._source
  const entities = extractEntities(s)

  return (
    <div className="incident-detail">
      <div className="breadcrumb">
        <button className="breadcrumb-link" onClick={() => navigate('/')}><ArrowLeft size={14} /> Dashboard</button>
        <span className="breadcrumb-sep">&gt;</span>
        <span>Incident {id.slice(-8)}</span>
      </div>
      <div className="incident-header panel">
        <div className="incident-header-top"><SeverityBadge level={s['rule.level']} /><h1 className="incident-title-large">{s['rule.description']}</h1></div>
        <div className="incident-meta">
          <span>Rule {s['rule.id']}</span>
          <span>Agent: {s['agent.name'] || '—'}</span>
          <span>{format(new Date(s['timestamp']), 'yyyy-MM-dd HH:mm:ss')}</span>
          <span>{formatDistanceToNow(new Date(s['timestamp']), { addSuffix: true })}</span>
        </div>
        <div className="incident-actions">
          <StatusPill incidentId={id} currentStatus={null} />
          <button className="btn-action" onClick={() => navigate('/')}><ArrowLeft size={14} /> Back</button>
        </div>
      </div>
      <div className="detail-grid">
        <div className="detail-left panel">
          <div className="panel-title">Affected Entities</div>
          {entities.map(e => <EntityPill key={e.value} type={e.type} value={e.value} />)}
          <div className="panel-title" style={{ marginTop: 16 }}>Rule Detail</div>
          <div className="detail-rule">{s['rule.description']}</div>
          <div className="detail-groups">Groups: {s['rule.groups']?.join(', ') || '—'}</div>
        </div>
        <div className="detail-center panel">
          <div className="panel-title">Event Timeline</div>
          <div className="timeline">
            {timeline.map(event => <TimelineEvent key={event._id} event={event} isHighlighted={event._id === id} />)}
          </div>
        </div>
        <div className="detail-right panel">
          <div className="panel-title">Raw Event</div>
          <pre className="raw-json">{JSON.stringify(s, null, 2)}</pre>
        </div>
      </div>
    </div>
  )
}

function extractEntities(s) {
  const entities = []
  if (s['data.srcip']) entities.push({ type: 'ip', value: s['data.srcip'] })
  if (s['agent.ip']) entities.push({ type: 'ip', value: s['agent.ip'] })
  if (s['data.win.eventdata.targetUserName']) entities.push({ type: 'user', value: s['data.win.eventdata.targetUserName'] })
  if (s['data.win.eventdata.subjectUserName']) entities.push({ type: 'user', value: s['data.win.eventdata.subjectUserName'] })
  if (s['agent.name']) entities.push({ type: 'host', value: s['agent.name'] })
  return [...new Map(entities.map(e => [e.value, e])).values()]
}
EOF

# EntityInvestigation.jsx
cat > src/views/EntityInvestigation.jsx << 'EOF'
import { useState, useEffect } from 'react'
import { useParams } from 'react-router-dom'
import { format } from 'date-fns'
import TimeRangePicker from '../components/layout/TimeRangePicker'
import { api } from '../utils/api'
import { entityTimelineQuery } from '../utils/queries'
import { SeverityBadge } from '../components/shared/SeverityBadge'
import { EntityPill } from '../components/shared/EntityPill'

export default function EntityInvestigation() {
  const { type, value } = useParams()
  const [timeRange, setTimeRange] = useState('now-24h')
  const [events, setEvents] = useState([])
  const [counts, setCounts] = useState({})
  const [loading, setLoading] = useState(true)

  useEffect(() => { refresh() }, [type, value, timeRange])

  const refresh = async () => {
    setLoading(true)
    try {
      const data = await api.search('wazuh-alerts-*', entityTimelineQuery(type, decodeURIComponent(value), timeRange))
      const hits = data.hits?.hits || []
      setEvents(hits)
      setCounts({
        total: hits.length,
        critical: hits.filter(e => e._source['rule.level'] >= 15).length,
        high: hits.filter(e => e._source['rule.level'] >= 11 && e._source['rule.level'] < 15).length,
        medium: hits.filter(e => e._source['rule.level'] >= 7 && e._source['rule.level'] < 11).length
      })
    } catch (e) { console.error(e) }
    setLoading(false)
  }

  return (
    <div className="entity-investigation">
      <div className="panel entity-header">
        <h1><EntityPill type={type} value={decodeURIComponent(value)} /></h1>
        <div className="entity-stats">
          <span>{counts.total} events</span>
          <span>{counts.critical} critical</span>
          <span>{counts.high} high</span>
          <span>{counts.medium} medium</span>
        </div>
      </div>
      <div className="dashboard-toolbar"><TimeRangePicker value={timeRange} onChange={setTimeRange} /></div>
      <div className="panel">
        <div className="panel-title">Unified Timeline</div>
        {loading ? <div className="loading">Loading...</div> : (
          <table className="incident-table">
            <thead><tr><th>Time</th><th>Source</th><th>Rule</th><th>Description</th><th>Sev</th></tr></thead>
            <tbody>
              {events.map(e => (
                <tr key={e._id}>
                  <td>{format(new Date(e._source['timestamp']), 'HH:mm:ss')}</td>
                  <td>{e._source['agent.name'] || '—'}</td>
                  <td>{e._source['rule.id']}</td>
                  <td>{e._source['rule.description']}</td>
                  <td><SeverityBadge level={e._source['rule.level']} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
EOF

# Sources.jsx
cat > src/views/Sources.jsx << 'EOF'
import { useState, useEffect } from 'react'
import TimeRangePicker from '../components/layout/TimeRangePicker'
import { api } from '../utils/api'
import { sourceViewQuery } from '../utils/queries'
import { SeverityBadge } from '../components/shared/SeverityBadge'

const TABS = [
  { key: 'ad', label: 'Active Directory' },
  { key: 'checkpoint', label: 'Checkpoint' },
  { key: 'fortigate', label: 'FortiGate' },
  { key: 'exchange', label: 'Exchange' }
]

export default function Sources() {
  const [activeTab, setActiveTab] = useState('ad')
  const [timeRange, setTimeRange] = useState('now-24h')
  const [events, setEvents] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => { refresh() }, [activeTab, timeRange])

  const refresh = async () => {
    setLoading(true)
    try {
      const data = await api.search('wazuh-alerts-*', sourceViewQuery(activeTab, timeRange))
      setEvents(data.hits?.hits || [])
    } catch (e) { console.error(e) }
    setLoading(false)
  }

  return (
    <div className="sources-view">
      <div className="sources-tabs">
        {TABS.map(t => (
          <button key={t.key} className={`source-tab ${activeTab === t.key ? 'active' : ''}`} onClick={() => setActiveTab(t.key)}>{t.label}</button>
        ))}
      </div>
      <div className="dashboard-toolbar"><TimeRangePicker value={timeRange} onChange={setTimeRange} /></div>
      <div className="panel">
        <div className="panel-title">{TABS.find(t => t.key === activeTab)?.label} Events ({events.length})</div>
        {loading ? <div className="loading">Loading...</div> : (
          <table className="incident-table">
            <thead><tr><th>Time</th><th>Rule</th><th>Description</th><th>Agent</th><th>Sev</th></tr></thead>
            <tbody>
              {events.map(e => (
                <tr key={e._id}>
                  <td>{new Date(e._source['timestamp']).toLocaleTimeString()}</td>
                  <td>{e._source['rule.id']}</td>
                  <td>{e._source['rule.description']}</td>
                  <td>{e._source['agent.name'] || '—'}</td>
                  <td><SeverityBadge level={e._source['rule.level']} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
EOF

# Rules.jsx
cat > src/views/Rules.jsx << 'EOF'
import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import TimeRangePicker from '../components/layout/TimeRangePicker'
import { api } from '../utils/api'
import { ruleFireCountsQuery } from '../utils/queries'

const levelName = (l) => l >= 15 ? 'CRIT' : l >= 11 ? 'HIGH' : l >= 7 ? 'MED' : l >= 4 ? 'LOW' : 'INFO'
const levelClass = (l) => l >= 15 ? 'critical' : l >= 11 ? 'high' : l >= 7 ? 'medium' : l >= 4 ? 'low' : 'info'

export default function Rules() {
  const [timeRange, setTimeRange] = useState('now-24h')
  const [rules, setRules] = useState([])
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()

  useEffect(() => { refresh() }, [timeRange])

  const refresh = async () => {
    setLoading(true)
    try {
      const data = await api.search('wazuh-alerts-*', ruleFireCountsQuery(timeRange))
      const buckets = data.aggregations?.by_rule?.buckets || []
      setRules(buckets.map(b => ({
        id: b.key, count: b.doc_count,
        level: Math.round(b.rule_level?.value || 0),
        description: b.rule_desc?.hits?.hits?.[0]?._source?.['rule.description'] || '—',
        lastFired: b.last_fired?.value
      })).sort((a, b) => b.count - a.count))
    } catch (e) { console.error(e) }
    setLoading(false)
  }

  return (
    <div className="rules-view">
      <div className="dashboard-toolbar">
        <TimeRangePicker value={timeRange} onChange={setTimeRange} />
        <span className="panel-title">{rules.length} rules fired</span>
      </div>
      <div className="panel">
        {loading ? <div className="loading">Loading...</div> : (
          <table className="incident-table rules-table">
            <thead><tr><th>ID</th><th>Name</th><th>Level</th><th>Count</th><th>Last Fired</th></tr></thead>
            <tbody>
              {rules.map(r => (
                <tr key={r.id} className="clickable" onClick={() => navigate('/', { state: { ruleFilter: r.id } })}>
                  <td>{r.id}</td><td>{r.description}</td>
                  <td><span className={`sev-badge ${levelClass(r.level)}`}>{levelName(r.level)}</span></td>
                  <td>{r.count}</td>
                  <td>{r.lastFired ? new Date(r.lastFired).toLocaleTimeString() : 'Never'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
EOF

# Investigate.jsx
cat > src/views/Investigate.jsx << 'EOF'
import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search } from 'lucide-react'

function detectEntityType(input) {
  const trimmed = input.trim()
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(trimmed)) return 'ip'
  if (/^[A-Z][A-Z0-9-]{2,}$/.test(trimmed)) return 'host'
  return 'user'
}

export default function Investigate() {
  const [query, setQuery] = useState('')
  const navigate = useNavigate()

  const handleSearch = (e) => {
    e.preventDefault()
    if (!query.trim()) return
    const type = detectEntityType(query)
    navigate(`/entity/${type}/${encodeURIComponent(query.trim())}`)
  }

  return (
    <div className="investigate-view" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', paddingTop: '80px' }}>
      <h1 style={{ color: 'var(--text-primary)', marginBottom: '24px', fontSize: '24px' }}>Investigate</h1>
      <form onSubmit={handleSearch} style={{ width: '100%', maxWidth: '600px' }}>
        <div style={{ position: 'relative' }}>
          <Search size={20} style={{ position: 'absolute', left: '16px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
          <input type="text" value={query} onChange={e => setQuery(e.target.value)}
            placeholder="Search by IP, username, or hostname..."
            style={{ width: '100%', padding: '14px 16px 14px 48px', borderRadius: 'var(--radius-lg)',
              border: '1px solid var(--border-default)', background: 'var(--bg-surface)',
              color: 'var(--text-primary)', fontSize: '15px', fontFamily: 'var(--font-sans)', outline: 'none' }} />
        </div>
      </form>
      <p style={{ color: 'var(--text-secondary)', marginTop: '16px', fontSize: '13px' }}>
        Type an IP, username, or hostname to view all events involving that entity.
      </p>
    </div>
  )
}
EOF

echo "Batch 6 done"
