#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# App.jsx
cat > src/App.jsx << 'EOF'
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import { useState, useEffect } from 'react'
import TopNav from './components/layout/TopNav'
import Dashboard from './views/Dashboard'
import IncidentDetail from './views/IncidentDetail'
import EntityInvestigation from './views/EntityInvestigation'
import Sources from './views/Sources'
import Rules from './views/Rules'
import Investigate from './views/Investigate'
import './styles/tokens.css'
import './App.css'

export default function App() {
  const [alertCounts, setAlertCounts] = useState(null)

  useEffect(() => {
    const refresh = () => {
      fetch('/api/wazuh-alerts-*/_search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          size: 0,
          query: { range: { timestamp: { gte: 'now-24h' } } },
          aggs: {
            by_severity: {
              range: {
                field: 'rule.level',
                ranges: [
                  { key: 'low', from: 1, to: 7 },
                  { key: 'medium', from: 7, to: 11 },
                  { key: 'high', from: 11, to: 15 },
                  { key: 'critical', from: 15 }
                ]
              }
            }
          }
        })
      })
      .then(r => r.json())
      .then(data => {
        const buckets = data.aggregations?.by_severity?.buckets || []
        setAlertCounts(Object.fromEntries(buckets.map(b => [b.key, b.doc_count])))
      })
      .catch(() => setAlertCounts({}))
    }
    refresh()
    const interval = setInterval(refresh, 60_000)
    return () => clearInterval(interval)
  }, [])

  return (
    <BrowserRouter>
      <div className="app">
        <TopNav alertCounts={alertCounts} />
        <main className="app-main">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/incident/:id" element={<IncidentDetail />} />
            <Route path="/entity/:type/:value" element={<EntityInvestigation />} />
            <Route path="/sources" element={<Sources />} />
            <Route path="/rules" element={<Rules />} />
            <Route path="/investigate" element={<Investigate />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}
EOF

# utils/api.js
cat > src/utils/api.js << 'EOF'
const BASE = '/api'

async function search(index, body) {
  const res = await fetch(`${BASE}/${index}/_search`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  })
  if (!res.ok) throw new Error(`OpenSearch error: ${res.status}`)
  return res.json()
}

async function getDocument(index, id) {
  const res = await fetch(`${BASE}/${index}/_doc/${id}`)
  if (!res.ok) throw new Error(`Not found: ${id}`)
  return res.json()
}

export const api = { search, getDocument }
EOF

# utils/queries.js
cat > src/utils/queries.js << 'EOF'
export const summaryCountsQuery = (timeRange) => ({
  size: 0,
  query: { range: { timestamp: { gte: timeRange } } },
  aggs: {
    by_severity: {
      range: {
        field: 'rule.level',
        ranges: [
          { key: 'low', from: 1, to: 7 },
          { key: 'medium', from: 7, to: 11 },
          { key: 'high', from: 11, to: 15 },
          { key: 'critical', from: 15 }
        ]
      }
    }
  }
})

export const alertVolumeQuery = (timeRange) => {
  const interval = timeRange === 'now-1h' ? '5m' : timeRange === 'now-4h' ? '15m' : '1h'
  return {
    size: 0,
    query: {
      bool: {
        must: [
          { range: { timestamp: { gte: timeRange } } },
          { range: { 'rule.level': { gte: 7 } } }
        ]
      }
    },
    aggs: {
      over_time: {
        date_histogram: { field: 'timestamp', calendar_interval: interval, min_doc_count: 0 },
        aggs: {
          by_level: {
            range: {
              field: 'rule.level',
              ranges: [
                { key: 'medium', from: 7, to: 11 },
                { key: 'high', from: 11, to: 15 },
                { key: 'critical', from: 15 }
              ]
            }
          }
        }
      }
    }
  }
}

export const topSourceIPsQuery = (timeRange) => ({
  size: 0,
  query: {
    bool: {
      must: [
        { range: { timestamp: { gte: timeRange } } },
        { range: { 'rule.level': { gte: 7 } } }
      ]
    }
  },
  aggs: { top_ips: { terms: { field: 'data.srcip', size: 10 } } }
})

export const topRuleCategoriesQuery = (timeRange) => ({
  size: 0,
  query: {
    bool: {
      must: [
        { range: { timestamp: { gte: timeRange } } },
        { range: { 'rule.level': { gte: 7 } } }
      ]
    }
  },
  aggs: { by_group: { terms: { field: 'rule.groups', size: 8 } } }
})

export const incidentFeedQuery = (timeRange, filters = {}) => {
  const must = [
    { range: { timestamp: { gte: timeRange } } },
    { range: { 'rule.level': { gte: 7 } } }
  ]
  if (filters.source) must.push({ term: { 'agent.name': filters.source } })
  if (filters.search) {
    must.push({
      multi_match: {
        query: filters.search,
        fields: ['rule.description', 'data.srcip', 'agent.name', 'data.win.eventdata.targetUserName']
      }
    })
  }
  const query = { bool: { must } }
  if (filters.level) {
    query.bool.filter = [{ range: { 'rule.level': { gte: filters.level.min, lt: filters.level.max } } }]
  }
  return {
    size: 50,
    sort: [{ timestamp: { order: 'desc' } }],
    query,
    _source: [
      'timestamp', 'rule.id', 'rule.level', 'rule.description',
      'rule.groups', 'agent.name', 'agent.ip', 'data.srcip',
      'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName', 'location'
    ]
  }
}

export const incidentTimelineQuery = (incident) => {
  const ts = new Date(incident._source.timestamp)
  const windowStart = new Date(ts.getTime() - 5 * 60 * 1000).toISOString()
  const windowEnd = new Date(ts.getTime() + 5 * 60 * 1000).toISOString()
  return {
    size: 200,
    sort: [{ timestamp: { order: 'asc' } }],
    query: {
      bool: {
        must: [{ range: { timestamp: { gte: windowStart, lte: windowEnd } } }],
        should: [
          { term: { 'agent.name': incident._source['agent.name'] } },
          { term: { 'data.srcip': incident._source['data.srcip'] } },
          { term: { 'data.win.eventdata.targetUserName': incident._source['data.win.eventdata.targetUserName'] } }
        ],
        minimum_should_match: 1
      }
    },
    _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups', 'agent.name', 'location', 'data']
  }
}

export const entityTimelineQuery = (entityType, entityValue, timeRange) => {
  const fieldMap = {
    ip:   ['data.srcip', 'data.dstip', 'agent.ip'],
    user: ['data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName', 'data.srcuser'],
    host: ['agent.name', 'data.hostname']
  }
  const fields = fieldMap[entityType] || fieldMap.host
  return {
    size: 500,
    sort: [{ timestamp: { order: 'desc' } }],
    query: {
      bool: {
        must: [{ range: { timestamp: { gte: timeRange } } }],
        should: fields.map(f => ({ term: { [f]: entityValue } })),
        minimum_should_match: 1
      }
    },
    _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups', 'agent.name', 'agent.ip', 'location', 'data.srcip', 'data.dstip', 'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName']
  }
}

export const ruleFireCountsQuery = (timeRange) => ({
  size: 0,
  query: { range: { timestamp: { gte: timeRange } } },
  aggs: {
    by_rule: {
      terms: { field: 'rule.id', size: 200 },
      aggs: {
        rule_level: { max: { field: 'rule.level' } },
        rule_desc:  { top_hits: { size: 1, _source: ['rule.description', 'rule.groups'] } },
        last_fired: { max: { field: 'timestamp' } }
      }
    }
  }
})

const SOURCE_FILTERS = {
  ad:         { bool: { should: [{ wildcard: { location: '*WinEvtLog*' } }, { wildcard: { location: '*Security*' } }], minimum_should_match: 1 } },
  checkpoint: { bool: { should: [{ wildcard: { location: '*checkpoint*' } }, { wildcard: { location: '*Check_Point*' } }], minimum_should_match: 1 } },
  fortigate:  { bool: { should: [{ wildcard: { location: '*fortigate*' } }, { term: { 'data.devicevendor': 'Fortinet' } }], minimum_should_match: 1 } },
  exchange:   { bool: { should: [{ wildcard: { location: '*Exchange*' } }, { wildcard: { location: '*MSExchange*' } }], minimum_should_match: 1 } }
}

export const sourceViewQuery = (sourceKey, timeRange) => ({
  size: 100,
  sort: [{ timestamp: { order: 'desc' } }],
  query: {
    bool: {
      must: [
        { range: { timestamp: { gte: timeRange } } },
        { range: { 'rule.level': { gte: 7 } } },
        SOURCE_FILTERS[sourceKey]
      ]
    }
  }
})
EOF

# hooks/useIncidentState.js
cat > src/hooks/useIncidentState.js << 'EOF'
import { useState, useEffect, useCallback, createContext, useContext } from 'react'

const StateContext = createContext(null)

const STATE_URL = '/api-state/incident_state.json'

export function IncidentStateProvider({ children }) {
  const [state, setState] = useState({})
  const [loaded, setLoaded] = useState(false)

  useEffect(() => {
    fetch(STATE_URL)
      .then(r => r.ok ? r.json() : {})
      .then(data => { setState(data || {}); setLoaded(true) })
      .catch(() => { setState({}); setLoaded(true) })
  }, [])

  const setStatus = useCallback(async (incidentId, status) => {
    const updated = { ...state, [incidentId]: { status, updatedAt: new Date().toISOString(), updatedBy: 'analyst' } }
    setState(updated)
    try {
      await fetch(STATE_URL, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(updated) })
    } catch (e) { console.warn('Failed to persist state:', e) }
  }, [state])

  const getStatus = useCallback((incidentId) => state[incidentId]?.status || 'open', [state])

  return (
    <StateContext.Provider value={{ state, setStatus, getStatus, loaded }}>
      {children}
    </StateContext.Provider>
  )
}

export function useIncidentState() {
  const ctx = useContext(StateContext)
  if (!ctx) throw new Error('useIncidentState must be used within IncidentStateProvider')
  return ctx
}
EOF

echo "Batch 3 done"
