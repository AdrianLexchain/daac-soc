import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search, User, Network, Shield, Landmark, Database, Zap, FileText, AlertTriangle, CheckCircle } from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'
import { api } from '../utils/api'
import { StatusPill } from '../components/shared/StatusPill'

function detectEntityType(input) {
  const trimmed = input.trim().toLowerCase()
  // Check IP
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(trimmed)) return 'ip'
  // Check Host FQDN or containing dots
  if (trimmed.includes('.')) return 'host'
  // Common host prefixes/substrings in the network environment
  if (/^(dsi-|dc|exch|win-|srv-|desktop-|fw-|forti|checkpoint)/i.test(trimmed)) return 'host'
  
  // Default to user (covers usernames like valeria, administrator, domain admins)
  return 'user'
}

const QUERY_TEMPLATES = [
  {
    label: 'All open critical alarms',
    icon: 'alert',
    index: 'siem_alarms-*',
    query: {
      bool: {
        must: [
          { range: { risk: { gte: 8 } } },
          { term: { 'status.keyword': 'open' } }
        ]
      }
    }
  },
  {
    label: 'High risk alarms this week',
    icon: 'zap',
    index: 'siem_alarms-*',
    query: {
      bool: {
        must: [
          { range: { risk: { gte: 5 } } },
          { range: { updated_at: { gte: 'now-7d' } } }
        ]
      }
    }
  },
  {
    label: 'Alarms with 5+ stages hit',
    icon: 'file',
    index: 'siem_alarms-*',
    query: {
      bool: {
        must: [
          { range: { updated_at: { gte: 'now-30d' } } }
        ],
        filter: [
          { script: { script: "doc['rules.status'].size() > 0" } }
        ]
      }
    }
  },
  {
    label: 'Closed / false positive alarms',
    icon: 'check',
    index: 'siem_alarms-*',
    query: {
      terms: { 'status.keyword': ['closed', 'false_positive'] }
    }
  }
]

const TEMPLATE_ICONS = {
  alert: AlertTriangle,
  zap: Zap,
  file: FileText,
  check: CheckCircle
}

export default function Investigate() {
  const [query, setQuery] = useState('')
  const [topEntities, setTopEntities] = useState({ ips: [], users: [], hosts: [] })
  const [loading, setLoading] = useState(true)
  const navigate = useNavigate()

  // Advanced search state
  const [searchIndex, setSearchIndex] = useState('siem_alarms-*')
  const [searchText, setSearchText] = useState('')
  const [rawQuery, setRawQuery] = useState('')
  const [useRawQuery, setUseRawQuery] = useState(false)
  const [results, setResults] = useState(null)
  const [searchLoading, setSearchLoading] = useState(false)
  const [searchError, setSearchError] = useState(null)

  useEffect(() => {
    const fetchTop = async () => {
      try {
        const res = await api.search('wazuh-alerts-*', {
          size: 0,
          query: { range: { timestamp: { gte: 'now-24h' } } },
          aggs: {
            top_ips: { terms: { field: 'data.srcip', size: 5 } },
            top_users: { terms: { field: 'data.win.eventdata.TargetUserName', size: 5 } },
            top_hosts: { terms: { field: 'data.win.system.computer', size: 5 } }
          }
        })

        setTopEntities({
          ips: res.aggregations?.top_ips?.buckets?.map(b => b.key) || [],
          users: res.aggregations?.top_users?.buckets?.map(b => b.key) || [],
          hosts: res.aggregations?.top_hosts?.buckets?.map(b => b.key) || []
        })
      } catch (e) {
        console.error('Failed to fetch top active entities:', e)
      }
      setLoading(false)
    }
    fetchTop()
  }, [])

  const handleSearch = (e) => {
    e.preventDefault()
    if (!query.trim()) return
    const type = detectEntityType(query)
    navigate(`/entity/${type}/${encodeURIComponent(query.trim())}`)
  }

  const executeSearch = async (index, osQuery) => {
    setSearchLoading(true)
    setSearchError(null)
    setResults(null)
    try {
      const res = await api.search(index, {
        query: osQuery,
        size: 50,
        sort: index === 'siem_alarms-*'
          ? [{ updated_at: { order: 'desc' } }]
          : [{ timestamp: { order: 'desc' } }]
      })
      setResults(res.hits?.hits || [])
    } catch (e) {
      setSearchError(e.message || 'Search failed')
    }
    setSearchLoading(false)
  }

  const handleFreeTextSearch = (e) => {
    e.preventDefault()
    if (!searchText.trim() && !useRawQuery) return
    if (useRawQuery && rawQuery.trim()) {
      try {
        const parsed = JSON.parse(rawQuery)
        executeSearch(searchIndex, parsed)
      } catch {
        setSearchError('Invalid JSON query')
      }
    } else if (searchText.trim()) {
      executeSearch(searchIndex, {
        query_string: { query: searchText }
      })
    }
  }

  const handleTemplateClick = (tpl) => {
    setSearchIndex(tpl.index)
    setSearchText('')
    setRawQuery(JSON.stringify(tpl.query, null, 2))
    setUseRawQuery(false)
    executeSearch(tpl.index, tpl.query)
  }

  return (
    <div className="investigate-view">
      <div className="investigate-header-section">
        <h1>Investigate Entity</h1>
        <p>Analyze log history and security alerts for specific hosts, users, or IP addresses.</p>
        
        <form onSubmit={handleSearch} className="investigate-form">
          <div className="search-bar-wrapper">
            <Search size={20} className="search-bar-icon" />
            <input
              type="text"
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="Search by IP (e.g. 10.200.128.9), User (e.g. valeria), or Hostname..."
              className="investigate-input"
            />
          </div>
        </form>
      </div>

      {/* Top Active Entities Widgets */}
      <div className="top-entities-panel panel">
        <div className="panel-title">Top Active Entities (Last 24h)</div>
        
        {loading ? (
          <div className="loading" style={{ padding: '20px 0' }}>Analyzing reporting logs...</div>
        ) : (
          <div className="top-entities-grid">
            {/* Top IPs */}
            <div className="top-entity-col">
              <div className="col-header-type">
                <Network size={16} /> <h4>Active IP Addresses</h4>
              </div>
              <div className="top-entity-list">
                {topEntities.ips.length === 0 ? <p className="empty-text">No active IPs</p> : 
                  topEntities.ips.map(ip => (
                    <button key={ip} onClick={() => navigate(`/entity/ip/${encodeURIComponent(ip)}`)} className="entity-link-btn">
                      <Shield size={12} /> {ip}
                    </button>
                  ))
                }
              </div>
            </div>

            {/* Top Users */}
            <div className="top-entity-col">
              <div className="col-header-type">
                <User size={16} /> <h4>Active User Accounts</h4>
              </div>
              <div className="top-entity-list">
                {topEntities.users.length === 0 ? <p className="empty-text">No active users</p> : 
                  topEntities.users.map(user => (
                    <button key={user} onClick={() => navigate(`/entity/user/${encodeURIComponent(user)}`)} className="entity-link-btn">
                      <Landmark size={12} /> {user}
                    </button>
                  ))
                }
              </div>
            </div>

            {/* Top Hosts */}
            <div className="top-entity-col">
              <div className="col-header-type">
                <Landmark size={16} /> <h4>Active Hostnames</h4>
              </div>
              <div className="top-entity-list">
                {topEntities.hosts.length === 0 ? <p className="empty-text">No active hosts</p> : 
                  topEntities.hosts.map(host => (
                    <button key={host} onClick={() => navigate(`/entity/host/${encodeURIComponent(host)}`)} className="entity-link-btn">
                      <Database size={12} /> {host}
                    </button>
                  ))
                }
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Advanced Search Section */}
      <div className="advanced-search-panel panel" style={{ marginTop: 24 }}>
        <div className="panel-title">Advanced Search</div>

        {/* Index selector + free-text search */}
        <form onSubmit={handleFreeTextSearch} className="adv-search-form">
          <div className="adv-search-row">
            <select
              value={searchIndex}
              onChange={e => setSearchIndex(e.target.value)}
              className="adv-index-select"
            >
              <option value="siem_alarms-*">siem_alarms-*</option>
              <option value="wazuh-alerts-*">wazuh-alerts-*</option>
            </select>
            <div className="search-bar-wrapper" style={{ flex: 1 }}>
              <Search size={18} className="search-bar-icon" />
              <input
                type="text"
                value={searchText}
                onChange={e => { setSearchText(e.target.value); setUseRawQuery(false) }}
                placeholder="Free-text search (Lucene syntax supported)..."
                className="investigate-input"
                style={{ fontSize: 13, padding: '10px 16px 10px 42px' }}
              />
            </div>
            <button type="submit" className="btn-action" style={{ whiteSpace: 'nowrap' }}>
              <Search size={14} /> Search
            </button>
          </div>
        </form>

        {/* Template buttons */}
        <div className="adv-templates" style={{ marginTop: 12 }}>
          <span style={{ fontSize: 11, color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em', marginRight: 8 }}>Quick queries:</span>
          {QUERY_TEMPLATES.map((tpl, i) => {
            const Icon = TEMPLATE_ICONS[tpl.icon] || Zap
            return (
              <button key={i} onClick={() => handleTemplateClick(tpl)} className="adv-template-btn">
                <Icon size={13} /> {tpl.label}
              </button>
            )
          })}
        </div>

        {/* Raw query toggle + editor */}
        <div style={{ marginTop: 12 }}>
          <button
            className="btn-action"
            style={{ fontSize: 12 }}
            onClick={() => setUseRawQuery(!useRawQuery)}
          >
            <FileText size={13} /> {useRawQuery ? 'Hide' : 'Show'} Raw OpenSearch Query
          </button>
          {useRawQuery && (
            <div style={{ marginTop: 8 }}>
              <textarea
                value={rawQuery}
                onChange={e => setRawQuery(e.target.value)}
                className="adv-raw-editor"
                rows={8}
                spellCheck={false}
                placeholder='{"query": {"match_all": {}}}'
              />
              <button
                onClick={() => {
                  if (!rawQuery.trim()) return
                  try {
                    const parsed = JSON.parse(rawQuery)
                    executeSearch(searchIndex, parsed.query || parsed)
                  } catch { setSearchError('Invalid JSON') }
                }}
                className="btn-action"
                style={{ marginTop: 6, fontSize: 12 }}
              >
                <Zap size={13} /> Execute Raw Query
              </button>
            </div>
          )}
        </div>

        {/* Error */}
        {searchError && (
          <div className="adv-search-error" style={{ marginTop: 12 }}>
            {searchError}
          </div>
        )}

        {/* Loading */}
        {searchLoading && (
          <div className="loading" style={{ padding: '20px 0' }}>Searching...</div>
        )}

        {/* Results table */}
        {results && !searchLoading && (
          <div style={{ marginTop: 16 }}>
            <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 8 }}>
              {results.length} result{results.length !== 1 ? 's' : ''} found
            </div>
            {results.length === 0 ? (
              <p className="empty-text">No results match your query.</p>
            ) : searchIndex === 'siem_alarms-*' ? (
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
                  {results.map(hit => {
                    const alarm = hit._source || {}
                    const id = alarm.alarm_id || hit._id
                    const stagesDone = (alarm.rules || []).filter(r => r.status === 'finished').length
                    return (
                      <tr key={hit._id} onClick={() => navigate(`/incident/${encodeURIComponent(id)}`)}>
                        <td>{alarm.risk ?? '—'} ({alarm.risk_class || '—'})</td>
                        <td style={{ fontWeight: 500 }}>
                          {alarm.title || alarm.name || id}
                        </td>
                        <td>{alarm.kingdom || '—'}</td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                          {stagesDone}/{(alarm.rules || []).length}
                        </td>
                        <td>
                          <StatusPill incidentId={id} currentStatus={alarm.status || 'open'} />
                        </td>
                        <td style={{ fontSize: 12, color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                          {alarm.updated_at ? formatDistanceToNow(new Date(alarm.updated_at), { addSuffix: true }) : '—'}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            ) : (
              <table className="incident-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Rule</th>
                    <th>Description</th>
                    <th>Source IP</th>
                    <th>Agent</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map(hit => {
                    const src = hit._source || {}
                    return (
                      <tr key={hit._id}>
                        <td style={{ fontSize: 12, fontFamily: 'var(--font-mono)', whiteSpace: 'nowrap' }}>
                          {src.timestamp ? formatDistanceToNow(new Date(src.timestamp), { addSuffix: true }) : '—'}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>
                          {src.rule?.id || '—'}
                        </td>
                        <td style={{ maxWidth: 400, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {src.rule?.description || '—'}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                          {src.data?.srcip || '—'}
                        </td>
                        <td style={{ fontSize: 12 }}>
                          {src.agent?.name || '—'}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
