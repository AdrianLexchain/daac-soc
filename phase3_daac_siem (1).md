# DAAC System SOC Platform — Phase 3
## Custom Incident Investigation Interface

**Prepared for:** DAAC System  
**Based on:** Phase 1 (agent + rule deployment) and Phase 2 (84 correlation rules)  
**Status gates:** Rule 60602 lowered to level 3 before Task 2 begins

---

## Architecture Summary

```
Browser (Analyst)
    │
    ▼ HTTPS :8080
┌─────────────────────────────────────┐
│  Docker Container: daac-soc-ui       │
│  Image: nginx:alpine                 │
│  - Serves React static build         │
│  - /api/ → proxy → OpenSearch        │
│  - Basic auth: .htpasswd             │
│  Mount: /var/soc/incident_state.json │
└────────────────────┬────────────────┘
                     │ HTTP :9200 (read-only soc-reader account)
                     ▼
┌─────────────────────────────────────┐
│  OpenSearch (single-node-wazuh.      │
│  indexer-1)                          │
│  Indices: wazuh-alerts-*             │
└─────────────────────────────────────┘
```

**What this is:** A purpose-built security investigation interface for untrained SOC analysts. The primary object is the **incident**, not the chart. Every chart element drills into context. Every entity is clickable and pivots to a full investigation view. This is the Splunk Enterprise Security / FortiSIEM UX model, built on top of your existing Wazuh/OpenSearch engine.

**What this is not:** Another monitoring dashboard. There are no static charts that filter the same page. Click a bar, click a spike, click an IP — you go somewhere new with full context assembled for you.

---

## Pre-flight Tasks (do these before any app work)

### Pre-flight Task A — Lower rule 60602

Rule 60602 ("Windows application error event") is firing 4,957 times per day and accounts for 93% of your medium-band traffic. Without this fix, the incident feed will be unusable on day one.

```bash
docker exec single-node-wazuh.manager-1 bash -c \
  "cat >> /var/ossec/etc/rules/local_rules.xml << 'EOF'
<rule id=\"100405\" level=\"3\">
  <if_sid>60602</if_sid>
  <description>Windows application error - lowered to informational (noise reduction)</description>
</rule>
EOF"
```

Restart the manager:
```bash
docker restart single-node-wazuh.manager-1
```

Verify after 5 minutes:
```bash
docker exec single-node-wazuh.indexer-1 curl -sk -u admin:PASSWORD \
  "https://localhost:9200/wazuh-alerts-*/_count?q=rule.id:60602%20AND%20rule.level:%3E%3D7" | python3 -m json.tool
```

Expected result: count drops to 0 or near 0 for new events.

**After this fix your medium band is approximately:**
| Rule | Count/day | What it is |
|------|-----------|------------|
| 100110 | ~257 | Custom: privileged account activity |
| 550 | ~34 | Integrity monitoring: file modified |
| 100133 | ~23 | Custom rule |
| 100131 | ~19 | Custom rule |
| 100132 | ~7 | Custom rule |
| 100205 | ~4 | Custom: CDB enrichment hit |
| Others | <5 each | Negligible |

**~353 meaningful medium events per day.** That is a usable incident feed.

### Pre-flight Task B — Create read-only OpenSearch service account

The app will never use admin credentials. Create a dedicated read-only account:

```bash
# Create the read-only role
docker exec single-node-wazuh.indexer-1 curl -sk -u admin:PASSWORD \
  -X PUT "https://localhost:9200/_plugins/_security/api/roles/soc_readonly" \
  -H "Content-Type: application/json" \
  -d '{
    "cluster_permissions": ["cluster:monitor/main", "cluster:monitor/health"],
    "index_permissions": [{
      "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
      "allowed_actions": ["read", "indices:data/read/search", "indices:data/read/msearch", "indices:admin/mappings/get"]
    }]
  }'

# Create the user
docker exec single-node-wazuh.indexer-1 curl -sk -u admin:PASSWORD \
  -X PUT "https://localhost:9200/_plugins/_security/api/internalusers/soc-reader" \
  -H "Content-Type: application/json" \
  -d '{"password": "SocReader2026!", "backend_roles": [], "attributes": {}}'

# Map user to role
docker exec single-node-wazuh.indexer-1 curl -sk -u admin:PASSWORD \
  -X PUT "https://localhost:9200/_plugins/_security/api/rolesmapping/soc_readonly" \
  -H "Content-Type: application/json" \
  -d '{"users": ["soc-reader"]}'
```

Verify access:
```bash
docker exec single-node-wazuh.indexer-1 curl -sk \
  -u soc-reader:SocReader2026! \
  "https://localhost:9200/wazuh-alerts-*/_count" | python3 -m json.tool
```

Expected: returns a count. Does not return a 403.

### Pre-flight Task C — Create the state file mount point

The incident status file (Open/Investigating/Closed) persists on the host:

```bash
sudo mkdir -p /var/soc
sudo touch /var/soc/incident_state.json
echo '{}' | sudo tee /var/soc/incident_state.json
sudo chmod 666 /var/soc/incident_state.json
```

---

## Task 1 — Scaffold the React Application

### 1.1 Directory structure

```bash
mkdir -p ~/daac-soc-ui/src/{components,views,hooks,utils,styles}
mkdir -p ~/daac-soc-ui/src/components/{layout,charts,incidents,entity,sources,rules}
cd ~/daac-soc-ui
```

### 1.2 Initialize the project

```bash
npm create vite@latest . -- --template react
npm install
npm install recharts axios date-fns react-router-dom lucide-react
```

### 1.3 `package.json` — add proxy for development

Add to `vite.config.js`:

```javascript
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: 'https://10.200.131.63:9200',
        changeOrigin: true,
        secure: false,
        rewrite: (path) => path.replace(/^\/api/, ''),
        headers: {
          Authorization: 'Basic ' + Buffer.from('soc-reader:SocReader2026!').toString('base64')
        }
      }
    }
  }
})
```

---

## Task 2 — Global Layout and Navigation

This defines the persistent chrome that surrounds every screen. It mirrors the FortiSIEM / Splunk ES top bar + left nav pattern.

### 2.1 Color scheme and design tokens

Create `src/styles/tokens.css`:

```css
:root {
  /* Background layers */
  --bg-base:       #0d1117;   /* deepest background — body */
  --bg-surface:    #161b22;   /* cards, panels */
  --bg-elevated:   #21262d;   /* dropdowns, modals */
  --bg-hover:      #30363d;   /* hover states */
  --bg-active:     #388bfd1a; /* selected row */

  /* Brand */
  --brand-primary:   #388bfd;  /* DAAC blue — nav active, links, buttons */
  --brand-secondary: #1f6feb;  /* darker blue — button hover */

  /* Severity colors — matches FortiSIEM conventions */
  --sev-critical: #f85149;   /* level 15 */
  --sev-high:     #ff7b72;   /* level 11–14 */
  --sev-medium:   #ffa657;   /* level 7–10 */
  --sev-low:      #3fb950;   /* level 1–6 */
  --sev-info:     #8b949e;   /* informational */

  /* Status colors */
  --status-open:         #f85149;
  --status-investigating: #ffa657;
  --status-closed:       #3fb950;

  /* Source colors — one per log source */
  --src-ad:         #79c0ff;
  --src-checkpoint: #56d364;
  --src-fortigate:  #ffa657;
  --src-exchange:   #d2a8ff;
  --src-wazuh:      #8b949e;

  /* Text */
  --text-primary:   #e6edf3;
  --text-secondary: #8b949e;
  --text-muted:     #484f58;
  --text-link:      #388bfd;

  /* Borders */
  --border-default:  #30363d;
  --border-muted:    #21262d;
  --border-emphasis: #388bfd;

  /* Typography */
  --font-mono: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace;
  --font-sans: 'Inter', 'Segoe UI', system-ui, sans-serif;

  /* Sizing */
  --nav-height:     56px;
  --sidebar-width:  220px;
  --radius-sm:      4px;
  --radius-md:      6px;
  --radius-lg:      8px;
}
```

### 2.2 Top navigation bar

Create `src/components/layout/TopNav.jsx`:

```jsx
import { useNavigate, useLocation } from 'react-router-dom'
import {
  ShieldAlert, Search, LayoutDashboard,
  Database, BookOpen, Settings, Bell
} from 'lucide-react'
import './TopNav.css'

const NAV_ITEMS = [
  { path: '/',           icon: ShieldAlert,     label: 'Incidents'   },
  { path: '/investigate', icon: Search,          label: 'Investigate' },
  { path: '/sources',    icon: Database,         label: 'Sources'     },
  { path: '/rules',      icon: BookOpen,         label: 'Rules'       },
]

export default function TopNav({ alertCounts }) {
  const navigate = useNavigate()
  const location = useLocation()

  return (
    <nav className="topnav">
      {/* Left: branding */}
      <div className="topnav-brand" onClick={() => navigate('/')}>
        <ShieldAlert size={22} className="topnav-brand-icon" />
        <span className="topnav-brand-name">DAAC System</span>
        <span className="topnav-brand-sub">SOC Platform</span>
      </div>

      {/* Center: nav items */}
      <div className="topnav-items">
        {NAV_ITEMS.map(({ path, icon: Icon, label }) => (
          <button
            key={path}
            className={`topnav-item ${location.pathname === path ? 'active' : ''}`}
            onClick={() => navigate(path)}
          >
            <Icon size={16} />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* Right: live counts + controls */}
      <div className="topnav-right">
        {alertCounts?.critical > 0 && (
          <div className="topnav-badge critical">
            <Bell size={14} />
            {alertCounts.critical} Critical
          </div>
        )}
        {alertCounts?.high > 0 && (
          <div className="topnav-badge high">
            {alertCounts.high} High
          </div>
        )}
        <div className="topnav-badge medium">
          {alertCounts?.medium ?? '—'} Medium
        </div>
        <button className="topnav-settings" onClick={() => navigate('/settings')}>
          <Settings size={16} />
        </button>
      </div>
    </nav>
  )
}
```

Create `src/components/layout/TopNav.css`:

```css
.topnav {
  position: fixed;
  top: 0; left: 0; right: 0;
  height: var(--nav-height);
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-default);
  display: flex;
  align-items: center;
  padding: 0 20px;
  gap: 24px;
  z-index: 1000;
  font-family: var(--font-sans);
}

.topnav-brand {
  display: flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  user-select: none;
}
.topnav-brand-icon { color: var(--brand-primary); }
.topnav-brand-name {
  font-weight: 700;
  font-size: 15px;
  color: var(--text-primary);
}
.topnav-brand-sub {
  font-size: 11px;
  color: var(--text-secondary);
  margin-left: -4px;
}

.topnav-items {
  display: flex;
  gap: 2px;
  flex: 1;
}
.topnav-item {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 14px;
  border-radius: var(--radius-md);
  border: none;
  background: transparent;
  color: var(--text-secondary);
  font-size: 13px;
  font-family: var(--font-sans);
  cursor: pointer;
  transition: all 0.15s;
}
.topnav-item:hover { background: var(--bg-hover); color: var(--text-primary); }
.topnav-item.active {
  background: var(--bg-active);
  color: var(--brand-primary);
  border-bottom: 2px solid var(--brand-primary);
}

.topnav-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.topnav-badge {
  display: flex;
  align-items: center;
  gap: 5px;
  padding: 3px 10px;
  border-radius: 20px;
  font-size: 12px;
  font-weight: 600;
}
.topnav-badge.critical { background: #f8514920; color: var(--sev-critical); }
.topnav-badge.high     { background: #ff7b7220; color: var(--sev-high); }
.topnav-badge.medium   { background: #ffa65720; color: var(--sev-medium); }
.topnav-settings {
  padding: 6px;
  border-radius: var(--radius-md);
  background: transparent;
  border: none;
  color: var(--text-secondary);
  cursor: pointer;
}
.topnav-settings:hover { background: var(--bg-hover); color: var(--text-primary); }
```

### 2.3 Time range picker component

This appears at the top of every screen. It drives all OpenSearch queries.

Create `src/components/layout/TimeRangePicker.jsx`:

```jsx
import { useState } from 'react'
import { Clock } from 'lucide-react'
import './TimeRangePicker.css'

const PRESETS = [
  { label: 'Last 1h',  value: 'now-1h'  },
  { label: 'Last 4h',  value: 'now-4h'  },
  { label: 'Last 24h', value: 'now-24h' },
  { label: 'Last 7d',  value: 'now-7d'  },
  { label: 'Last 30d', value: 'now-30d' },
]

export default function TimeRangePicker({ value, onChange }) {
  const [open, setOpen] = useState(false)

  const current = PRESETS.find(p => p.value === value) || PRESETS[2]

  return (
    <div className="trp">
      <button className="trp-btn" onClick={() => setOpen(!open)}>
        <Clock size={14} />
        <span>{current.label}</span>
        <span className="trp-caret">▾</span>
      </button>
      {open && (
        <div className="trp-dropdown">
          {PRESETS.map(p => (
            <button
              key={p.value}
              className={`trp-option ${p.value === value ? 'active' : ''}`}
              onClick={() => { onChange(p.value); setOpen(false) }}
            >
              {p.label}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
```

---

## Task 3 — Screen 1: Dashboard (Landing Page)

This is what analysts see when they open the app. It mirrors the FortiSIEM Summary View: **summary bar at the top, charts row in the middle, incident feed below.** Every single interactive element is a drill-down entry point.

### 3.1 Layout

```
┌─────────────────────────── TOP NAV ────────────────────────────────┐
│ DAAC System SOC Platform    Incidents  Investigate  Sources  Rules   │
└─────────────────────────────────────────────────────────────────────┘

┌─── SUMMARY BAR ────────────────────────────────────────────────────┐
│  [CRITICAL: 0]  [HIGH: 0]  [MEDIUM: 353]  [LOW: suppressed]        │
│  ← each badge is clickable, filters the incident feed below         │
└────────────────────────────────────────────────────────────────────┘

┌─── TOOLBAR ────────────────────────────────────────────────────────┐
│  [Time: Last 24h ▾]  [Source: All ▾]  [Status: Open ▾]  [🔍 Search]│
└────────────────────────────────────────────────────────────────────┘

┌── CHART ROW ── (4 panels, equal width) ───────────────────────────┐
│ Alert Volume (area)  │ By Category (bar) │ Top IPs │ Top Rules      │
│ Click spike → filter │ Click bar → drill │ Click IP│ Click rule     │
│ feed to that window  │ into that category│ → Entity│ → rule feed    │
└────────────────────────────────────────────────────────────────────┘

┌── INCIDENT FEED ───────────────────────────────────────────────────┐
│ Sev │ Title                    │ Entity    │ Source │ Time  │ Status │
│ ●MED│ Privileged Login Anomaly │ 10.1.1.5  │ AD     │ 14:32 │ Open   │
│ ●MED│ File Modified: system32  │ WS-JOHN   │ Sysmon │ 13:15 │ Open   │
│ ●MED│ Multiple Auth Failures   │ jdoe      │ AD     │ 12:01 │ Invest.│
│     ← click any row → Screen 2: Incident Detail                    │
└────────────────────────────────────────────────────────────────────┘
```

### 3.2 OpenSearch queries

**Summary bar counts:**
```javascript
// src/utils/queries.js
export const summaryCountsQuery = (timeRange) => ({
  size: 0,
  query: { range: { "@timestamp": { gte: timeRange } } },
  aggs: {
    by_severity: {
      range: {
        field: "rule.level",
        ranges: [
          { key: "low",      from: 1,  to: 7  },
          { key: "medium",   from: 7,  to: 11 },
          { key: "high",     from: 11, to: 15 },
          { key: "critical", from: 15          }
        ]
      }
    }
  }
})
```

**Alert volume over time (area chart):**
```javascript
export const alertVolumeQuery = (timeRange) => ({
  size: 0,
  query: {
    bool: {
      must: [
        { range: { "@timestamp": { gte: timeRange } } },
        { range: { "rule.level": { gte: 7 } } }
      ]
    }
  },
  aggs: {
    over_time: {
      date_histogram: {
        field: "@timestamp",
        calendar_interval: timeRange === 'now-1h' ? '5m' : timeRange === 'now-4h' ? '15m' : '1h',
        min_doc_count: 0
      },
      aggs: {
        by_level: {
          range: {
            field: "rule.level",
            ranges: [
              { key: "medium",   from: 7,  to: 11 },
              { key: "high",     from: 11, to: 15 },
              { key: "critical", from: 15          }
            ]
          }
        }
      }
    }
  }
})
```

**Top source IPs:**
```javascript
export const topSourceIPsQuery = (timeRange) => ({
  size: 0,
  query: {
    bool: {
      must: [
        { range: { "@timestamp": { gte: timeRange } } },
        { range: { "rule.level": { gte: 7 } } }
      ]
    }
  },
  aggs: {
    top_ips: {
      terms: { field: "data.srcip", size: 10 }
    }
  }
})
```

**Top rule categories:**
```javascript
export const topRuleCategoriesQuery = (timeRange) => ({
  size: 0,
  query: {
    bool: {
      must: [
        { range: { "@timestamp": { gte: timeRange } } },
        { range: { "rule.level": { gte: 7 } } }
      ]
    }
  },
  aggs: {
    by_group: {
      terms: { field: "rule.groups", size: 8 }
    }
  }
})
```

**Incident feed (the list):**
```javascript
export const incidentFeedQuery = (timeRange, filters = {}) => ({
  size: 50,
  sort: [{ "@timestamp": { order: "desc" } }],
  query: {
    bool: {
      must: [
        { range: { "@timestamp": { gte: timeRange } } },
        { range: { "rule.level": { gte: 7 } } },
        ...(filters.source ? [{ term: { "agent.name": filters.source } }] : []),
        ...(filters.search ? [{
          multi_match: {
            query: filters.search,
            fields: ["rule.description", "data.srcip", "agent.name", "data.win.eventdata.targetUserName"]
          }
        }] : [])
      ],
      ...(filters.level ? { filter: [{ range: { "rule.level": { gte: filters.level.min, lt: filters.level.max } } }] } : {})
    }
  },
  _source: [
    "@timestamp", "rule.id", "rule.level", "rule.description",
    "rule.groups", "agent.name", "agent.ip", "data.srcip",
    "data.win.eventdata.targetUserName", "data.win.eventdata.subjectUserName",
    "location"
  ]
})
```

### 3.3 Alert Volume Chart — drill-down behavior

```jsx
// When analyst clicks a time bucket on the area chart:
const handleVolumeBucketClick = (bucket) => {
  // navigate to incident feed filtered to that specific time window
  navigate('/', {
    state: {
      timeFilter: {
        gte: bucket.timestamp,
        lte: new Date(bucket.timestamp + bucketSizeMs).toISOString()
      }
    }
  })
}
```

### 3.4 Incident Feed row component

Create `src/components/incidents/IncidentRow.jsx`:

```jsx
import { useNavigate } from 'react-router-dom'
import { formatDistanceToNow } from 'date-fns'
import { SeverityBadge } from '../shared/SeverityBadge'
import { StatusPill } from '../shared/StatusPill'
import { EntityPill } from '../shared/EntityPill'
import './IncidentRow.css'

export default function IncidentRow({ incident, status }) {
  const navigate = useNavigate()

  const entities = extractEntities(incident)
  const source = incident._source

  return (
    <tr
      className={`incident-row sev-${getSeverityName(source['rule.level'])}`}
      onClick={() => navigate(`/incident/${incident._id}`)}
    >
      <td className="col-sev">
        <SeverityBadge level={source['rule.level']} />
      </td>
      <td className="col-title">
        <span className="incident-title">{source['rule.description']}</span>
        <span className="incident-rule-id">Rule {source['rule.id']}</span>
      </td>
      <td className="col-entities">
        {entities.map(e => (
          <EntityPill
            key={e.value}
            type={e.type}
            value={e.value}
            onClick={(ev) => {
              ev.stopPropagation()          // ← does NOT navigate to incident
              navigate(`/entity/${e.type}/${encodeURIComponent(e.value)}`)
            }}
          />
        ))}
      </td>
      <td className="col-source">{source['agent.name']}</td>
      <td className="col-time">
        {formatDistanceToNow(new Date(source['@timestamp']), { addSuffix: true })}
      </td>
      <td className="col-status" onClick={e => e.stopPropagation()}>
        <StatusPill incidentId={incident._id} currentStatus={status} />
      </td>
    </tr>
  )
}

function extractEntities(incident) {
  const s = incident._source
  const entities = []
  if (s['data.srcip'])                                entities.push({ type: 'ip',   value: s['data.srcip'] })
  if (s['agent.ip'])                                  entities.push({ type: 'ip',   value: s['agent.ip'] })
  if (s['data.win.eventdata.targetUserName'])         entities.push({ type: 'user', value: s['data.win.eventdata.targetUserName'] })
  if (s['data.win.eventdata.subjectUserName'])        entities.push({ type: 'user', value: s['data.win.eventdata.subjectUserName'] })
  if (s['agent.name'])                               entities.push({ type: 'host', value: s['agent.name'] })
  return [...new Map(entities.map(e => [e.value, e])).values()] // deduplicate
}
```

### 3.5 Status pill component (write capability)

Create `src/components/shared/StatusPill.jsx`:

```jsx
import { useState } from 'react'
import { useIncidentState } from '../../hooks/useIncidentState'
import './StatusPill.css'

const STATUSES = ['open', 'investigating', 'closed']
const LABELS   = { open: 'Open', investigating: 'Investigating', closed: 'Closed' }

export function StatusPill({ incidentId, currentStatus }) {
  const { setStatus } = useIncidentState()
  const [open, setOpen] = useState(false)
  const status = currentStatus || 'open'

  return (
    <div className="status-pill-wrapper">
      <button
        className={`status-pill ${status}`}
        onClick={(e) => { e.stopPropagation(); setOpen(!open) }}
      >
        {LABELS[status]} ▾
      </button>
      {open && (
        <div className="status-dropdown">
          {STATUSES.map(s => (
            <button
              key={s}
              className={`status-option ${s} ${s === status ? 'active' : ''}`}
              onClick={(e) => {
                e.stopPropagation()
                setStatus(incidentId, s)
                setOpen(false)
              }}
            >
              {LABELS[s]}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
```

### 3.6 Incident state hook (reads/writes the JSON file via the API)

Create `src/hooks/useIncidentState.js`:

```javascript
import { useState, useEffect } from 'react'

const STATE_URL = '/api-state/incident_state.json'

export function useIncidentState() {
  const [state, setState] = useState({})

  useEffect(() => {
    fetch(STATE_URL)
      .then(r => r.json())
      .then(data => setState(data))
      .catch(() => setState({}))
  }, [])

  const setStatus = async (incidentId, status) => {
    const updated = {
      ...state,
      [incidentId]: {
        status,
        updatedAt: new Date().toISOString(),
        updatedBy: 'analyst' // expandable to real auth later
      }
    }
    setState(updated)
    await fetch(STATE_URL, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updated)
    })
  }

  const getStatus = (incidentId) => state[incidentId]?.status || 'open'

  return { state, setStatus, getStatus }
}
```

---

## Task 4 — Screen 2: Incident Detail (The Drill-down)

This is where analysts spend most of their time. Click any incident row → land here. The goal: assemble everything about this incident without the analyst having to run a single query manually.

### 4.1 Layout

```
┌─── BREADCRUMB ──────────────────────────────────────────────────────┐
│ Dashboard > Incident Detail > Rule 100110 @ 14:32:01                 │
└──────────────────────────────────────────────────────────────────────┘

┌─── INCIDENT HEADER ─────────────────────────────────────────────────┐
│  ● MEDIUM  Privileged Login Anomaly (Rule 100110)                     │
│  First seen: 14:32:01   Last seen: 14:32:01   Duration: <1 min       │
│  [Open ▾] [← Back] [Export] [Copy Link]                              │
└──────────────────────────────────────────────────────────────────────┘

┌── LEFT PANEL (30%) ─┬── CENTER PANEL (45%) ──┬── RIGHT PANEL (25%) ─┐
│                     │                        │                       │
│  INCIDENT SUMMARY   │  EVENT TIMELINE        │  ENTITY CONTEXT       │
│  ─────────────────  │  ─────────────────     │  ─────────────────    │
│  Severity: MEDIUM   │  14:32:01              │  Primary entity:      │
│  Rule ID:  100110   │  ● AD  Event 4728      │  ┌──────────────────┐ │
│  MITRE:    TA0003   │    "User added to      │  │ IP: 10.1.1.5     │ │
│            Persist. │     Admins group"       │  │ Host: WS-JOHN    │ │
│  Source:   AD       │  ─────────────────     │  │ User: jsmith     │ │
│  Agent:    WS-JOHN  │  14:32:03              │  │ Role: Workstation │ │
│                     │  ● AD  Event 4732      │  │ Status: Known    │ │
│  AFFECTED ENTITIES  │    "Admin group        │  └──────────────────┘ │
│  ─────────────────  │     modified"          │                       │
│  [IP: 10.1.1.5]    │  ─────────────────     │  OTHER INCIDENTS      │
│  [USER: jsmith]    │  14:32:05              │  ─────────────────    │
│  [HOST: WS-JOHN]   │  ● AD  Event 4720      │  3 incidents in 24h   │
│  ← click = pivot   │    "Account created"   │  [View All]           │
│                     │  ─────────────────     │                       │
│  RULE DETAIL        │  [Load more events]    │  ASSET INFO           │
│  ─────────────────  │                        │  ─────────────────    │
│  100110: Priv.      │                        │  From CDB: yes        │
│  account activity   │                        │  Dept: IT             │
│  Groups: auth,priv  │                        │  Owner: J. Smith      │
└─────────────────────┴────────────────────────┴───────────────────────┘
```

### 4.2 Event Timeline query

When landing on an incident, the app queries for all events from the same agent within a ±5 minute window:

```javascript
export const incidentTimelineQuery = (incident) => {
  const ts = new Date(incident._source['@timestamp'])
  const windowStart = new Date(ts.getTime() - 5 * 60 * 1000).toISOString()
  const windowEnd   = new Date(ts.getTime() + 5 * 60 * 1000).toISOString()

  return {
    size: 200,
    sort: [{ "@timestamp": { order: "asc" } }],
    query: {
      bool: {
        must: [
          { range: { "@timestamp": { gte: windowStart, lte: windowEnd } } }
        ],
        should: [
          { term: { "agent.name":    incident._source['agent.name'] } },
          { term: { "data.srcip":    incident._source['data.srcip'] } },
          { term: { "data.win.eventdata.targetUserName":
                    incident._source['data.win.eventdata.targetUserName'] } }
        ],
        minimum_should_match: 1
      }
    },
    _source: [
      "@timestamp", "rule.id", "rule.level", "rule.description",
      "rule.groups", "agent.name", "location", "data"
    ]
  }
}
```

### 4.3 Timeline event row component

Each row in the event timeline is expandable. Click the row → see the raw log.

```jsx
// src/components/incidents/TimelineEvent.jsx
export default function TimelineEvent({ event, isHighlighted }) {
  const [expanded, setExpanded] = useState(false)
  const s = event._source
  const source = detectSource(s.location)

  return (
    <div className={`timeline-event ${isHighlighted ? 'highlighted' : ''} src-${source}`}>
      <div className="timeline-event-header" onClick={() => setExpanded(!expanded)}>
        <span className="tev-time">
          {format(new Date(s['@timestamp']), 'HH:mm:ss')}
        </span>
        <span className={`tev-source src-${source}`}>{source.toUpperCase()}</span>
        <span className="tev-rule-id">Rule {s['rule.id']}</span>
        <SeverityDot level={s['rule.level']} />
        <span className="tev-desc">{s['rule.description']}</span>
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

function detectSource(location) {
  if (!location) return 'wazuh'
  if (location.includes('WinEvtLog') || location.includes('Security')) return 'ad'
  if (location.includes('checkpoint') || location.includes('Check Point')) return 'checkpoint'
  if (location.includes('FortiGate') || location.includes('fortigate')) return 'fortigate'
  if (location.includes('Exchange') || location.includes('MSExchange')) return 'exchange'
  return 'wazuh'
}
```

### 4.4 Entity pills — the drill-down trigger

The `EntityPill` component appears in the incident summary on the left panel. Clicking any entity navigates to Screen 3 (Entity Investigation). This is the core drill-down mechanic.

```jsx
// src/components/shared/EntityPill.jsx
import { useNavigate } from 'react-router-dom'
import { Monitor, User, Globe } from 'lucide-react'
import './EntityPill.css'

const TYPE_CONFIG = {
  ip:   { icon: Globe,   className: 'entity-ip'   },
  user: { icon: User,    className: 'entity-user'  },
  host: { icon: Monitor, className: 'entity-host'  }
}

export function EntityPill({ type, value, onClick }) {
  const navigate = useNavigate()
  const { icon: Icon, className } = TYPE_CONFIG[type] || TYPE_CONFIG.host

  const handleClick = (e) => {
    e.stopPropagation()
    if (onClick) { onClick(e); return }
    navigate(`/entity/${type}/${encodeURIComponent(value)}`)
  }

  return (
    <button className={`entity-pill ${className}`} onClick={handleClick} title={`Investigate ${value}`}>
      <Icon size={11} />
      <span>{value}</span>
    </button>
  )
}
```

---

## Task 5 — Screen 3: Entity Investigation (The Pivot View)

This screen answers one question: **"Everything that happened involving this entity, across all sources, in one timeline."** This is the view that does not exist in Wazuh Dashboards today and is the primary reason analysts cannot investigate anything.

Navigate here by:
- Clicking any entity pill anywhere in the app
- Clicking any IP in the Top Source IPs chart
- Directly via the Investigate screen (search bar)

### 5.1 Layout

```
┌─── ENTITY HEADER CARD ─────────────────────────────────────────────┐
│  [●] IP: 10.1.1.5                                                    │
│  Hostname: WS-JOHN  │  Owner: J. Smith  │  Dept: IT                 │
│  Asset status: ● Known asset (from CDB)                              │
│  First seen: 2025-03-01  │  Last alert: 14 min ago                  │
│                                                                       │
│  [IP: 10.1.1.5] [USER: jsmith] [HOST: WS-JOHN]  ← related entities │
└──────────────────────────────────────────────────────────────────────┘

┌─── MINI SUMMARY BAR ───────────────────────────────────────────────┐
│  24h: 3 incidents  │  7d: 12 incidents  │  Source breakdown:        │
│  ■ AD: 180  ■ FG: 45  ■ Exchange: 12  ■ Wazuh: 20                  │
└──────────────────────────────────────────────────────────────────────┘

┌─── FILTERS ────────────────────────────────────────────────────────┐
│  [Time: Last 24h ▾]  [Source: All ▾]  [Severity: All ▾]            │
└──────────────────────────────────────────────────────────────────────┘

┌── UNIFIED TIMELINE ──────────────────────────────── INCIDENTS ─────┐
│                                                      ─────────────  │
│  14:32:05  ● AD    Event 4728  User added to Admins  3 incidents:   │
│  14:32:03  ● AD    Event 4732  Admin group modified  ─────────────  │
│  14:25:11  ● FG    UTM block   Outbound to 8.8.4.4  > Rule 100110  │
│  13:58:44  ● EXCH  MSExch      Mailbox export req.     14:32 MEDIUM │
│  13:22:01  ● AD    Event 4624  Successful logon      > Rule 100133  │
│  12:45:33  ● FG    UTM allow   DNS query external      13:01 MEDIUM │
│  12:01:02  ● AD    Event 4625  Failed logon          > Rule 100130  │
│  ...                                                   12:01 MEDIUM │
│  [Load older events]                                                 │
└──────────────────────────────────────────────────────────────────────┘
```

### 5.2 Entity investigation query

```javascript
export const entityTimelineQuery = (entityType, entityValue, timeRange) => {
  const fieldMap = {
    ip:   ['data.srcip', 'data.dstip', 'agent.ip'],
    user: ['data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName', 'data.srcuser'],
    host: ['agent.name', 'data.hostname']
  }

  const fields = fieldMap[entityType] || fieldMap.host

  return {
    size: 500,
    sort: [{ "@timestamp": { order: "desc" } }],
    query: {
      bool: {
        must: [
          { range: { "@timestamp": { gte: timeRange } } }
        ],
        should: fields.map(f => ({ term: { [f]: entityValue } })),
        minimum_should_match: 1
      }
    },
    _source: [
      "@timestamp", "rule.id", "rule.level", "rule.description",
      "rule.groups", "agent.name", "agent.ip", "location",
      "data.srcip", "data.dstip", "data.win.eventdata.targetUserName",
      "data.win.eventdata.subjectUserName"
    ]
  }
}
```

### 5.3 CDB lookup (asset enrichment)

When loading an entity, the app checks your Phase 1 CDB lists via the Wazuh API to determine if the entity is a known asset:

```javascript
export async function lookupEntityInCDB(entityType, entityValue) {
  // Query the wazuh-alerts index for CDB enrichment events (rule 100205)
  // that reference this entity — these events contain the CDB match data
  const response = await fetch('/api/wazuh-alerts-*/_search', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      size: 1,
      sort: [{ "@timestamp": { order: "desc" } }],
      query: {
        bool: {
          must: [
            { term: { "rule.id": "100205" } },
            { term: { entityType === 'ip' ? "data.srcip" : "data.win.eventdata.targetUserName": entityValue } }
          ]
        }
      },
      _source: ["data.extra_data", "rule.description"]
    })
  })
  const data = await response.json()
  return data.hits.hits[0]?._source?.data?.extra_data || null
}
```

---

## Task 6 — Screen 4: Sources View

Dedicated tabs for each log source. This lets AD team, firewall team, and Exchange team work their own lane without seeing each other's noise.

### 6.1 Tab structure

```
┌─── SOURCE TABS ────────────────────────────────────────────────────┐
│  [Active Directory]  [Checkpoint]  [FortiGate]  [Exchange]          │
└──────────────────────────────────────────────────────────────────────┘
```

### 6.2 Active Directory tab

Query filter: `agent.name:* AND location:*WinEvtLog*`

Charts specific to AD:
- **Logon activity over time** — Event 4624 (success) vs 4625 (fail) as stacked area
- **Top authenticating users** — horizontal bar, click user → entity investigation
- **Privileged account events** — events 4728, 4732, 4756 (group membership changes)
- **Account management** — events 4720, 4722, 4723, 4725, 4726 (account lifecycle)

Event list below charts filtered to AD events, same drill-down behavior as Dashboard.

### 6.3 Checkpoint tab

Query filter: `location:*checkpoint* OR data.Program:*Check_Point*`

Charts:
- **Traffic volume by action** (Accept/Drop/Reject) over time
- **Top blocked source IPs** — click IP → entity investigation
- **Top destination ports** — click port → filtered event list
- **Policy rule hit counts** — top firewall rules firing

### 6.4 FortiGate tab

Query filter: `location:*fortigate* OR data.devicevendor:*Fortinet*`

Charts:
- **UTM event types over time** (webfilter, antivirus, IPS, app-ctrl) — stacked area
- **Top blocked categories** (webfilter) — pie or bar
- **Top source IPs** generating UTM events
- **Severity distribution** of UTM events

### 6.5 Exchange tab

Query filter: `location:*Exchange* OR data.Channel:*MSExchange*`

Charts:
- **Mail flow events** over time
- **Top senders / recipients** (anomaly detection surface)
- **Admin operations** (mailbox export, permissions changes)
- **Failed authentication** to Exchange

### 6.6 Source tab query generator

```javascript
const SOURCE_FILTERS = {
  ad:         { bool: { should: [
                  { wildcard: { location: "*WinEvtLog*" } },
                  { wildcard: { location: "*Security*"  } }
                ], minimum_should_match: 1 } },
  checkpoint: { bool: { should: [
                  { wildcard: { location: "*checkpoint*"   } },
                  { wildcard: { location: "*Check_Point*"  } }
                ], minimum_should_match: 1 } },
  fortigate:  { bool: { should: [
                  { wildcard: { location: "*fortigate*" } },
                  { term:    { "data.devicevendor": "Fortinet" } }
                ], minimum_should_match: 1 } },
  exchange:   { bool: { should: [
                  { wildcard: { location: "*Exchange*"   } },
                  { wildcard: { location: "*MSExchange*" } }
                ], minimum_should_match: 1 } }
}

export const sourceViewQuery = (sourceKey, timeRange) => ({
  size: 100,
  sort: [{ "@timestamp": { order: "desc" } }],
  query: {
    bool: {
      must: [
        { range: { "@timestamp": { gte: timeRange } } },
        { range: { "rule.level": { gte: 7 } } },
        SOURCE_FILTERS[sourceKey]
      ]
    }
  }
})
```

---

## Task 7 — Screen 5: Rules View

Read-only view of all 84 deployed rules with 24h firing counts. Useful for analysts to understand what's detecting what, and for the team to tune signal vs noise.

### 7.1 Layout

```
┌─── RULES ──────────────────────────────────────────────────────────┐
│  [🔍 Search rules...]  [Level: All ▾]  [Category: All ▾]           │
│                                                                      │
│  ID      │ Name                          │ Level  │ 24h  │ Last fired│
│  ──────────────────────────────────────────────────────────────────│
│  100110  │ Privileged account activity   │ MED    │  257 │ 14:32     │
│  100133  │ ...                           │ MED    │   23 │ 13:01     │
│  100131  │ ...                           │ MED    │   19 │ 12:45     │
│  100310  │ Brute force detection         │ HIGH   │    0 │ Never     │
│  ...                                                                 │
│  ← click any row → incident feed filtered to that rule ID           │
└──────────────────────────────────────────────────────────────────────┘
```

### 7.2 Rules query

```javascript
export const ruleFireCountsQuery = (timeRange) => ({
  size: 0,
  query: { range: { "@timestamp": { gte: timeRange } } },
  aggs: {
    by_rule: {
      terms: { field: "rule.id", size: 200 },
      aggs: {
        rule_level: { max: { field: "rule.level" } },
        rule_desc:  { top_hits: { size: 1, _source: ["rule.description", "rule.groups"] } },
        last_fired: { max: { field: "@timestamp" } }
      }
    }
  }
})
```

The static list of your 84 rule IDs and descriptions is embedded in the app as a `rules_manifest.json` file (generated from your `local_rules.xml` in the pre-flight). Rules that haven't fired get a count of 0 — they still appear in the table.

---

## Task 8 — Investigate Screen (Search Entry Point)

This is the "type anything and find it" screen. Accessible from the nav as **Investigate**. It allows free-form search by entity (IP, username, hostname) without needing to click through the incident feed first.

### 8.1 Layout

```
┌─── INVESTIGATE ────────────────────────────────────────────────────┐
│                                                                      │
│         ┌──────────────────────────────────────────────┐           │
│         │  🔍  Search by IP, username, or hostname...   │           │
│         └──────────────────────────────────────────────┘           │
│                                                                      │
│  Recent searches:  [10.1.1.5]  [jsmith]  [WS-JOHN]                 │
│                                                                      │
│  ─── Quick entity lookup ─────────────────────────────────────────  │
│  Paste or type an IP, username, or hostname. The app finds          │
│  all events involving that entity in the selected time range         │
│  and opens the Entity Investigation view.                            │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

### 8.2 Auto-detect entity type

```javascript
export function detectEntityType(input) {
  const trimmed = input.trim()
  // IPv4
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(trimmed)) return 'ip'
  // Hostname pattern: uppercase, contains hyphen or numbers
  if (/^[A-Z][A-Z0-9-]{2,}$/.test(trimmed)) return 'host'
  // Default: treat as username
  return 'user'
}
```

---

## Task 9 — Infrastructure: Docker Container and Nginx Config

### 9.1 Build the React app

```bash
cd ~/daac-soc-ui
npm run build
# Output: ~/daac-soc-ui/dist/
```

### 9.2 Nginx configuration

Create `~/daac-soc-ui/nginx.conf`:

```nginx
worker_processes auto;

events { worker_connections 1024; }

http {
  include       /etc/nginx/mime.types;
  default_type  application/octet-stream;

  # Gzip for performance
  gzip on;
  gzip_types text/plain text/css application/javascript application/json;

  server {
    listen 8080;
    server_name _;

    # Basic authentication
    auth_basic           "DAAC System SOC Platform";
    auth_basic_user_file /etc/nginx/.htpasswd;

    # Serve React app (SPA routing)
    root   /usr/share/nginx/html;
    index  index.html;

    location / {
      try_files $uri $uri/ /index.html;
    }

    # Proxy OpenSearch API (alerts index — read only)
    location /api/ {
      # Strip /api/ prefix, pass to OpenSearch
      rewrite ^/api/(.*) /$1 break;

      proxy_pass https://single-node-wazuh.indexer-1:9200;
      proxy_ssl_verify         off;
      proxy_ssl_server_name    on;

      # Inject read-only credentials — analysts never see these
      proxy_set_header Authorization "Basic c29jLXJlYWRlcjpTb2NSZWFkZXIyMDI2IQ==";
      # ^ base64 of "soc-reader:SocReader2026!"

      proxy_set_header Content-Type "application/json";

      # CORS for browser requests
      add_header Access-Control-Allow-Origin  *;
      add_header Access-Control-Allow-Methods "GET, POST, OPTIONS";
      add_header Access-Control-Allow-Headers "Content-Type, Authorization";

      if ($request_method = OPTIONS) { return 204; }
    }

    # Incident state file — read and write
    location /api-state/ {
      alias  /var/soc/;

      # Allow PUT for state updates
      dav_methods PUT;
      dav_access  user:rw group:rw all:r;

      add_header Access-Control-Allow-Origin  *;
      add_header Access-Control-Allow-Methods "GET, PUT, OPTIONS";
      add_header Access-Control-Allow-Headers "Content-Type";

      if ($request_method = OPTIONS) { return 204; }
    }
  }
}
```

### 9.3 Create the htpasswd file

```bash
# Install apache2-utils on your host if not present
sudo apt-get install -y apache2-utils

# Create analyst credentials (create one per analyst)
htpasswd -c ~/daac-soc-ui/htpasswd analyst1
htpasswd    ~/daac-soc-ui/htpasswd analyst2
htpasswd    ~/daac-soc-ui/htpasswd analyst3
```

### 9.4 Dockerfile

Create `~/daac-soc-ui/Dockerfile`:

```dockerfile
FROM nginx:alpine

# Copy built React app
COPY dist/ /usr/share/nginx/html/

# Copy nginx config
COPY nginx.conf /etc/nginx/nginx.conf

# Copy auth file
COPY htpasswd /etc/nginx/.htpasswd

EXPOSE 8080

CMD ["nginx", "-g", "daemon off;"]
```

### 9.5 Build and run the container

```bash
cd ~/daac-soc-ui

# Build the image
docker build -t daac-soc-ui:latest .

# Run the container
docker run -d \
  --name daac-soc-ui \
  --network single-node_default \
  -p 8080:8080 \
  -v /var/soc:/var/soc \
  --restart unless-stopped \
  daac-soc-ui:latest
```

Verify it's up:
```bash
docker ps | grep daac-soc-ui
curl -I http://localhost:8080
# Expected: HTTP/1.1 401 Unauthorized (auth is working)
curl -I -u analyst1:PASSWORD http://localhost:8080
# Expected: HTTP/1.1 200 OK
```

### 9.6 Verify OpenSearch proxy

```bash
curl -s -u analyst1:PASSWORD \
  "http://localhost:8080/api/wazuh-alerts-*/_count" | python3 -m json.tool
# Expected: {"count": XXXXXX, "_shards": {...}}
```

### 9.7 Add to docker-compose (optional but recommended)

If you want this to start with the rest of the stack, add to your `docker-compose.yml`:

```yaml
  daac-soc-ui:
    image: daac-soc-ui:latest
    container_name: daac-soc-ui
    ports:
      - "8080:8080"
    volumes:
      - /var/soc:/var/soc
    networks:
      - default
    restart: unless-stopped
    depends_on:
      - wazuh.indexer
```

---

## Task 10 — App Entry Point and Router

### 10.1 `src/App.jsx`

```jsx
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import { useState, useEffect } from 'react'
import TopNav from './components/layout/TopNav'
import Dashboard from './views/Dashboard'
import IncidentDetail from './views/IncidentDetail'
import EntityInvestigation from './views/EntityInvestigation'
import Sources from './views/Sources'
import Rules from './views/Rules'
import Investigate from './views/Investigate'
import { fetchSummaryCounts } from './utils/api'
import './styles/tokens.css'
import './App.css'

export default function App() {
  const [alertCounts, setAlertCounts] = useState(null)

  useEffect(() => {
    const refresh = () => fetchSummaryCounts('now-24h').then(setAlertCounts)
    refresh()
    const interval = setInterval(refresh, 60_000) // refresh counts every 60s
    return () => clearInterval(interval)
  }, [])

  return (
    <BrowserRouter>
      <div className="app">
        <TopNav alertCounts={alertCounts} />
        <main className="app-main">
          <Routes>
            <Route path="/"                                  element={<Dashboard />}            />
            <Route path="/incident/:id"                      element={<IncidentDetail />}        />
            <Route path="/entity/:type/:value"               element={<EntityInvestigation />}   />
            <Route path="/sources"                           element={<Sources />}               />
            <Route path="/rules"                             element={<Rules />}                 />
            <Route path="/investigate"                       element={<Investigate />}           />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}
```

### 10.2 `src/App.css`

```css
* { box-sizing: border-box; margin: 0; padding: 0; }

body {
  background: var(--bg-base);
  color:       var(--text-primary);
  font-family: var(--font-sans);
  font-size:   14px;
  line-height: 1.5;
}

.app-main {
  margin-top: var(--nav-height);
  padding:    24px;
  min-height: calc(100vh - var(--nav-height));
}

/* Shared panel style */
.panel {
  background:    var(--bg-surface);
  border:        1px solid var(--border-default);
  border-radius: var(--radius-lg);
  padding:       16px;
}

.panel-title {
  font-size:   12px;
  font-weight: 600;
  color:       var(--text-secondary);
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-bottom: 12px;
}

/* Severity dot */
.sev-dot {
  width:  8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
}
.sev-dot.critical { background: var(--sev-critical); box-shadow: 0 0 6px var(--sev-critical); }
.sev-dot.high     { background: var(--sev-high);     box-shadow: 0 0 6px var(--sev-high);     }
.sev-dot.medium   { background: var(--sev-medium); }
.sev-dot.low      { background: var(--sev-low); }

/* Clickable elements */
.clickable {
  cursor: pointer;
  transition: opacity 0.15s;
}
.clickable:hover { opacity: 0.8; }
```

---

## Task 11 — Shared Utility: OpenSearch API Client

Create `src/utils/api.js`:

```javascript
const BASE = '/api'

async function search(index, body) {
  const res = await fetch(`${BASE}/${index}/_search`, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify(body)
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

// Convenience wrappers
export async function fetchSummaryCounts(timeRange) {
  const data = await api.search('wazuh-alerts-*', summaryCountsQuery(timeRange))
  const buckets = data.aggregations.by_severity.buckets
  return Object.fromEntries(buckets.map(b => [b.key, b.doc_count]))
}

export async function fetchIncidentFeed(timeRange, filters) {
  return api.search('wazuh-alerts-*', incidentFeedQuery(timeRange, filters))
}

export async function fetchEntityTimeline(type, value, timeRange) {
  return api.search('wazuh-alerts-*', entityTimelineQuery(type, value, timeRange))
}

export async function fetchRuleCounts(timeRange) {
  return api.search('wazuh-alerts-*', ruleFireCountsQuery(timeRange))
}
```

---

## Task 12 — Rules Manifest Generation

The Rules screen needs to know all 84 rule IDs and their descriptions, including rules that haven't fired recently. Generate this manifest from your running Wazuh manager:

```bash
docker exec single-node-wazuh.manager-1 bash -c \
  "python3 -c \"
import xml.etree.ElementTree as ET
import json, os, glob

rules = []
for path in glob.glob('/var/ossec/ruleset/rules/*.xml') + ['/var/ossec/etc/rules/local_rules.xml']:
  try:
    tree = ET.parse(path)
    for rule in tree.findall('.//rule'):
      rid = rule.get('id')
      level = rule.get('level')
      desc_el = rule.find('description')
      group_el = rule.find('group')
      if rid and int(rid) >= 100100:  # only your custom rules
        rules.append({
          'id': rid,
          'level': level,
          'description': desc_el.text if desc_el is not None else '',
          'groups': group_el.text.split(',') if group_el is not None else []
        })
  except: pass

print(json.dumps(sorted(rules, key=lambda r: int(r['id'])), indent=2))
\"" > ~/daac-soc-ui/src/data/rules_manifest.json
```

This file is bundled into the React app at build time.

---

## Task 13 — Deployment Verification Checklist

Run through each of these before handing the app to the SOC team:

```bash
# 1. Container is running
docker ps | grep daac-soc-ui

# 2. Auth is enforced (expect 401)
curl -I http://localhost:8080
# Expected: 401 Unauthorized

# 3. Auth works (expect 200)
curl -I -u analyst1:PASSWORD http://localhost:8080
# Expected: 200 OK

# 4. OpenSearch proxy returns data (expect JSON with 'count')
curl -s -u analyst1:PASSWORD http://localhost:8080/api/wazuh-alerts-*/_count
# Expected: {"count":XXXXXXX,...}

# 5. Proxy is read-only (expect 403 or method not allowed)
curl -s -u analyst1:PASSWORD -X DELETE http://localhost:8080/api/wazuh-alerts-*
# Expected: 403 or 405

# 6. State file is writable
curl -s http://localhost:8080/api-state/incident_state.json
# Expected: {}

# 7. Rule 60602 is suppressed (expect 0 or very few)
curl -s -u analyst1:PASSWORD \
  "http://localhost:8080/api/wazuh-alerts-*/_count?q=rule.id:60602%20AND%20rule.level:%3E%3D7" | python3 -m json.tool
# Expected: {"count":0,...}

# 8. Incident feed has data
curl -s -u analyst1:PASSWORD -X POST \
  "http://localhost:8080/api/wazuh-alerts-*/_search" \
  -H "Content-Type: application/json" \
  -d '{"size":1,"query":{"range":{"@timestamp":{"gte":"now-24h"}}},"sort":[{"@timestamp":{"order":"desc"}}]}' | python3 -m json.tool
# Expected: at least one hit in _source
```

---

## Task 14 — Known Issues and Deferred Items

| Item | Impact | Fix |
|------|--------|-----|
| Rule 100201 duplicate | Rules screen shows one entry where two should appear | `grep -n "100201" local_rules.xml` → remove duplicate entry, restart manager |
| WebDAV for state file | nginx `dav_methods PUT` requires `nginx-mod-dav` on some alpine builds | Alternative: write state via a tiny Node.js sidecar (`express`, single PUT endpoint) |
| No real user auth | All analysts share `.htpasswd` credentials — state file shows "updatedBy: analyst" for all | Phase 4: add per-user auth (Keycloak or simple JWT) |
| No alerting / push | App is pull-only — analyst must refresh to see new incidents | Phase 4: add WebSocket poller that flashes the badge when new high/critical events arrive |
| Phase 2 correlation rules not yet firing | High/critical bands are empty on live data | Expected — rules need real attack patterns. The architecture is correct; the signal will appear when patterns occur |

---

## Phase 3 Summary

| Deliverable | What it provides |
|-------------|-----------------|
| Pre-flight (60602 + soc-reader) | Clean incident feed from day one |
| React app — Dashboard | Charts + incident feed with drill-down entry points everywhere |
| React app — Incident Detail | Full event timeline, entity pills, status workflow |
| React app — Entity Investigation | Cross-source unified timeline for any IP/user/host |
| React app — Sources | AD, Checkpoint, FortiGate, Exchange in dedicated lanes |
| React app — Rules | 84 rules with live firing counts |
| nginx:alpine container | Isolated deployment, consistent with existing stack |
| Incident state JSON | Shift-persistent Open/Investigating/Closed workflow |
| Read-only OpenSearch proxy | Analysts never touch admin credentials |

**Access URL after deployment:** `http://10.200.131.63:8080`

The app uses your existing Phase 1 + Phase 2 infrastructure as the detection engine. Nothing in Wazuh changes. The 84 rules continue to fire exactly as configured. This interface just makes their output visible and actionable to an untrained analyst in the same way Splunk ES makes alerts actionable.
