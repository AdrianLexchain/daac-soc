import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { format } from 'date-fns'
import { Database, ShieldCheck, HardDrive, Mail, Activity, ArrowUpRight } from 'lucide-react'
import TimeRangePicker from '../components/layout/TimeRangePicker'
import { api } from '../utils/api'
import { sourceViewQuery } from '../utils/queries'
import { SeverityBadge } from '../components/shared/SeverityBadge'
import { detectSource, getSourceLabel } from '../utils/source'
import { extractEntities } from '../utils/entities'
import { EntityPill } from '../components/shared/EntityPill'

function safeFormat(ts, fmt) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (isNaN(d.getTime())) return '—'
  return format(d, fmt)
}

const TABS = [
  { key: 'fortigate',  label: 'FortiGate FW',  desc: 'Perimeter firewall & UTM',   ip: '192.168.200.25',  icon: ShieldCheck },
  { key: 'checkpoint', label: 'Checkpoint FW', desc: 'Core gateway firewall',      ip: '192.168.200.100', icon: Database },
  { key: 'ad',         label: 'Active Directory', desc: 'Domain Controllers (dc1/2)', ip: '10.200.128.x',    icon: HardDrive },
  { key: 'exchange',   label: 'Exchange Server', desc: 'Exchange mail server',       ip: '192.168.18.53',   icon: Mail },
  { key: 'windows',    label: 'Windows Server', desc: 'System log collector',       ip: '192.168.120.x',   icon: HardDrive },
  { key: 'linux',      label: 'Linux Syslog',   desc: 'Syslog daemon collector',     ip: '192.168.21.5',    icon: Activity }
]

export default function Sources() {
  const [activeTab, setActiveTab] = useState('fortigate')
  const [timeRange, setTimeRange] = useState('now-24h')
  const [events, setEvents] = useState([])
  const [counts, setCounts] = useState({})
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()

  useEffect(() => { refresh() }, [activeTab, timeRange])

  const refresh = async () => {
    setLoading(true)
    try {
      const data = await api.search('wazuh-alerts-*', sourceViewQuery(activeTab, timeRange))
      const hits = data.hits?.hits || []
      setEvents(hits)
      setCounts({
        total: hits.length,
        critical: hits.filter(e => e._source.rule?.level >= 15).length,
        high: hits.filter(e => e._source.rule?.level >= 11 && e._source.rule?.level < 15).length,
        medium: hits.filter(e => e._source.rule?.level >= 7 && e._source.rule?.level < 11).length
      })
    } catch (e) { console.error(e) }
    setLoading(false)
  }

  // Calculate approximate EPS (Events Per Second) based on timeRange
  const getSeconds = (tr) => {
    if (tr === 'now-1h') return 3600
    if (tr === 'now-4h') return 4 * 3600
    if (tr === 'now-24h') return 24 * 3600
    return 7 * 24 * 3600
  }
  const eps = (counts.total / getSeconds(timeRange)).toFixed(4)
  const status = counts.total > 0 ? 'Online' : 'Offline'

  const activeAsset = TABS.find(t => t.key === activeTab)
  const IconComponent = activeAsset?.icon || Database

  return (
    <div className="sources-view">
      {/* Dynamic Log Source Status Cards Grid */}
      <div className="sources-tabs-grid">
        {TABS.map(t => {
          const isSelected = activeTab === t.key
          const Icon = t.icon
          return (
            <div 
              key={t.key} 
              className={`source-card-tab ${isSelected ? 'active' : ''}`}
              onClick={() => setActiveTab(t.key)}
            >
              <div className="source-card-header">
                <Icon size={18} className="source-card-icon" />
                <span className={`status-badge-dot ${isSelected && counts.total > 0 ? 'online' : 'offline'}`}></span>
              </div>
              <div className="source-card-body">
                <h3 className="source-card-title">{t.label}</h3>
                <p className="source-card-desc">{t.desc}</p>
                <div className="source-card-meta">
                  <span>{t.ip}</span>
                </div>
              </div>
            </div>
          )
        })}
      </div>

      <div className="dashboard-toolbar">
        <TimeRangePicker value={timeRange} onChange={setTimeRange} />
        <button className="btn-action" onClick={() => navigate('/', { state: { sourceFilter: activeTab } })}>
          <ArrowUpRight size={14} /> Filter Incidents
        </button>
      </div>

      {/* Asset metrics panel */}
      <div className="source-metrics-panel panel">
        <div className="panel-title">{activeAsset?.label} Status</div>
        <div className="source-stats">
          <div className="source-stat">
            <span className="source-stat-value">{counts.total}</span>
            <span className="source-stat-label">Total Events</span>
          </div>
          <div className="source-stat">
            <span className="source-stat-value">{eps}</span>
            <span className="source-stat-label">Events / Sec</span>
          </div>
          <div className="source-stat">
            <span className={`source-stat-value status-text ${status.toLowerCase()}`}>{status}</span>
            <span className="source-stat-label">Operational Status</span>
          </div>
          <div className="source-stat sev-critical">
            <span className="source-stat-value">{counts.critical || 0}</span>
            <span className="source-stat-label">Critical Alerts</span>
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-title">{activeAsset?.label} Raw Logs ({events.length})</div>
        {loading ? <div className="loading">Loading logs...</div> : (
          <table className="incident-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Rule ID</th>
                <th>Description</th>
                <th>Entities</th>
                <th>Severity</th>
              </tr>
            </thead>
            <tbody>
              {events.map(e => {
                const s = e._source
                const evEntities = extractEntities(s)
                return (
                  <tr key={e._id} className="clickable" onClick={() => navigate(`/incident/${e._id}`)}>
                    <td className="col-time">{safeFormat(s.timestamp, 'MMM dd HH:mm:ss')}</td>
                    <td>{s.rule?.id}</td>
                    <td style={{ fontWeight: 500 }}>{s.rule?.description}</td>
                    <td onClick={ev => ev.stopPropagation()}>
                      <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        {evEntities.slice(0, 3).map(ent => (
                          <EntityPill
                            key={ent.value}
                            type={ent.type}
                            value={ent.value}
                            onClick={() => navigate(`/entity/${ent.type}/${encodeURIComponent(ent.value)}`)}
                          />
                        ))}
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
  )
}
