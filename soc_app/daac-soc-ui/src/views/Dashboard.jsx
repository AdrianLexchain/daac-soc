import { useState, useEffect } from 'react'
import { useNavigate, useLocation } from 'react-router-dom'
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, BarChart, Bar } from 'recharts'
import { Search, RotateCcw } from 'lucide-react'
import TimeRangePicker from '../components/layout/TimeRangePicker'
import IncidentCard from '../components/incidents/IncidentCard'
import { api } from '../utils/api'
import {
  alarmListQuery, alarmSummaryCountsQuery, alarmVolumeQuery, alarmTopSourcesQuery
} from '../utils/queries'
import { useIncidentState } from '../hooks/useIncidentState'

export default function Dashboard() {
  const [timeRange, setTimeRange] = useState('now-24h')
  const [counts, setCounts] = useState({})
  const [volume, setVolume] = useState([])
  const [topIPs, setTopIPs] = useState([])
  const [categories, setCategories] = useState([])
  const [incidents, setIncidents] = useState([])
  const [loading, setLoading] = useState(true)
  const [lastUpdated, setLastUpdated] = useState(null)
  
  const navigate = useNavigate()
  const location = useLocation()

  // Custom filters
  const [searchInput, setSearchInput] = useState('')
  const [searchFilter, setSearchFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('all')
  const { getStatus } = useIncidentState()

  const levelFilter = location.state?.levelFilter

  useEffect(() => { refresh() }, [timeRange, levelFilter, searchFilter, statusFilter])

  // Auto-refresh every 30 seconds
  useEffect(() => {
    const interval = setInterval(refresh, 30_000)
    return () => clearInterval(interval)
  }, [timeRange, levelFilter, searchFilter, statusFilter])

  const refresh = async () => {
    setLoading(true)

    const dsiemFilters = { risk: levelFilter, search: searchFilter, status: statusFilter !== 'all' ? statusFilter : undefined }
    try {
      const [summaryRes, alarmData, volumeRes, sourcesRes] = await Promise.allSettled([
        api.searchAlarms(alarmSummaryCountsQuery(timeRange)),
        api.searchAlarms(alarmListQuery(timeRange, dsiemFilters)),
        api.searchAlarms(alarmVolumeQuery(timeRange)),
        api.searchAlarms(alarmTopSourcesQuery(timeRange))
      ])

      // Severity counts from risk_class aggregation
      if (summaryRes.status === 'fulfilled') {
        const buckets = summaryRes.value.aggregations?.by_risk_class?.buckets || []
        const riskMap = {}
        buckets.forEach(b => { riskMap[b.key.toLowerCase()] = b.doc_count })
        setCounts({
          critical: riskMap['critical'] || 0,
          high: riskMap['high'] || 0,
          medium: riskMap['medium'] || 0,
          low: riskMap['low'] || 0
        })
      }

      // Alert volume from DSIEM alarms
      if (volumeRes.status === 'fulfilled') {
        setVolume((volumeRes.value.aggregations?.over_time?.buckets || []).map(b => ({
          time: b.key_as_string,
          medium: b.by_risk.buckets.find(x => x.key === 'medium')?.doc_count || 0,
          high: b.by_risk.buckets.find(x => x.key === 'high')?.doc_count || 0,
          critical: b.by_risk.buckets.find(x => x.key === 'critical')?.doc_count || 0
        })))
      }

      // Top IPs + categories from DSIEM
      if (sourcesRes.status === 'fulfilled') {
        setTopIPs((sourcesRes.value.aggregations?.top_src_ips?.buckets || []).map(b => ({ name: b.key, count: b.doc_count })))
        setCategories((sourcesRes.value.aggregations?.by_kingdom?.buckets || []).map(b => ({ name: b.key, count: b.doc_count })))
      }

      const hits = alarmData.status === 'fulfilled' ? (alarmData.value.hits?.hits || []) : []
      setIncidents(hits)
      setLastUpdated(new Date())
    } catch (e) {
      console.warn('DSIEM alarm query failed:', e.message)
      setIncidents([])
    }
    setLoading(false)
  }

  // Client-side status filtering
  const filteredIncidents = incidents.filter(inc => {
    const s = inc._source
    const id = s?.alarm_id || inc._id
    const docStatus = s?.status || 'open'
    const status = getStatus(id, docStatus)
    if (statusFilter === 'all') return true
    return status.toLowerCase() === statusFilter.toLowerCase()
  })

  const clearFilters = () => {
    setSearchInput('')
    setSearchFilter('')
    setStatusFilter('all')
    navigate('/', { state: {} })
  }

  const hasActiveFilters = levelFilter || searchFilter || statusFilter !== 'all'

  return (
    <div className="dashboard">
      {/* Summary Bar */}
      <div className="summary-bar">
        {['critical','high','medium','low'].map(sev => (
          <button key={sev} className={`summary-badge ${sev} ${levelFilter === sev ? 'active' : ''}`} onClick={() => navigate('/', { state: { levelFilter: sev } })}>
            <span className="summary-count">{counts[sev] ?? 0}</span>
            <span className="summary-label">{sev}</span>
          </button>
        ))}
        <div className="summary-badge open-count">
          <span className="summary-count">{filteredIncidents.filter(inc => {
            const s = inc._source?.status || 'open'
            return s === 'open' || s === 'investigating' || s === 'escalated'
          }).length}</span>
          <span className="summary-label">open</span>
        </div>
      </div>

      {/* Toolbar */}
      <div className="dashboard-toolbar">
        <TimeRangePicker value={timeRange} onChange={setTimeRange} />

        {/* Search Input */}
        <div className="search-box-container">
          <input
            type="text"
            placeholder="Search IP, User, Rule..."
            value={searchInput}
            onChange={e => setSearchInput(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter') setSearchFilter(searchInput) }}
            className="dashboard-search-input"
          />
          <button className="btn-search-icon" onClick={() => setSearchFilter(searchInput)}>
            <Search size={14} />
          </button>
        </div>

        {/* Status Dropdown */}
        <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} className="dashboard-filter-select">
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="escalated">Escalated</option>
          <option value="closed">Closed</option>
          <option value="false_positive">False Positive</option>
        </select>

        <button className="btn-refresh" onClick={refresh}>Refresh</button>

        {hasActiveFilters && (
          <button className="btn-clear-filter" onClick={clearFilters}>
            <RotateCcw size={13} /> Reset Filters
          </button>
        )}
      </div>

      {/* Charts Row */}
      <div className="charts-row">
        <div className="panel chart-panel">
          <div className="panel-title">Alarm Volume</div>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={volume}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" />
              <XAxis dataKey="time" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} tickFormatter={v => v?.slice(11,16) || v} />
              <YAxis tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
              <Tooltip contentStyle={{ background: 'var(--bg-surface)', border: '1px solid var(--border-default)', color: 'var(--text-primary)' }} />
              <Area type="monotone" dataKey="medium" stackId="1" stroke="var(--sev-medium)" fill="var(--sev-medium)" fillOpacity={0.3} />
              <Area type="monotone" dataKey="high" stackId="1" stroke="var(--sev-high)" fill="var(--sev-high)" fillOpacity={0.3} />
              <Area type="monotone" dataKey="critical" stackId="1" stroke="var(--sev-critical)" fill="var(--sev-critical)" fillOpacity={0.3} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="panel chart-panel">
          <div className="panel-title">Top Source IPs (Click to investigate)</div>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart 
              data={topIPs} 
              layout="vertical"
              onClick={(state) => {
                if (state && state.activePayload && state.activePayload[0]) {
                  const ip = state.activePayload[0].payload.name
                  navigate(`/entity/ip/${encodeURIComponent(ip)}`)
                }
              }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" />
              <XAxis type="number" tick={{ fill: 'var(--text-secondary)', fontSize: 11 }} />
              <YAxis dataKey="name" type="category" width={100} tick={{ fill: 'var(--text-secondary)', fontSize: 10 }} />
              <Tooltip contentStyle={{ background: 'var(--bg-surface)', border: '1px solid var(--border-default)', color: 'var(--text-primary)' }} />
              <Bar dataKey="count" fill="var(--brand-primary)" radius={[0,4,4,0]} style={{ cursor: 'pointer' }} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* DSIEM Alarm Feed */}
      <div className="panel incident-feed-panel">
        <div className="panel-title">
          DSIEM Alarms ({filteredIncidents.length})
          {levelFilter ? ` — ${levelFilter} only` : ''}
          {searchFilter ? ` — "${searchFilter}"` : ''}
        </div>
        {loading ? <div className="loading">Loading...</div> : incidents.length === 0 ? (
          <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-secondary)' }}>
            <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 8 }}>No DSIEM alarms in this time range</div>
            <div style={{ fontSize: 12 }}>Alarms will appear here once the DSIEM correlation engine processes incoming alerts.</div>
          </div>
        ) : (
          <table className="incident-table">
            <thead>
              <tr><th>Risk</th><th>Directive</th><th>Stages</th><th>Entities</th><th>Kingdom</th><th>Progress</th><th>Time</th><th>Status</th></tr>
            </thead>
            <tbody>
              {filteredIncidents.map(inc => (
                <IncidentCard key={inc._id} incident={inc} status={getStatus(inc._source?.alarm_id || inc._id, inc._source?.status)} mode="dsiem" />
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
