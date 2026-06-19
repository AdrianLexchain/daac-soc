# DAAC SOC Platform — Technical Architecture & Correlation Strategy

> Date: 2026-05-29
> Status: Phase 3 (Custom React Dashboard + OpenSearch)
> Next: Phase 4 (Enterprise SIEM-style correlation engine)

---

## 1. SYSTEM OVERVIEW

### What We Have
A SOC (Security Operations Center) platform built around Wazuh + OpenSearch + a custom React UI. The system ingests logs from multiple sources, normalizes them through Wazuh, indexes them in OpenSearch, and presents them through a React dashboard.

### Infrastructure (Air-Gapped)
```
Ubuntu Server (10.200.131.63)
├── Docker Compose
│   ├── single-node-wazuh.indexer-1  (OpenSearch, :9200)
│   ├── Wazuh Manager (:1514 UDP syslog, API)
│   └── daac-soc-ui (:8080, our React app)
│
└── /var/soc/incident_state.json   (incident status persistence)
```

### Data Flow
```
FortiGate FW ──┐
Checkpoint FW ─┤
Windows AD ─────┼──> [syslog/514] ──> Wazuh Manager
Exchange ───────┤     (decoding + rule matching)
Linux/SSH ──────┘              │
                               ↓
                    wazuh-alerts-4.x-YYYY.MM.DD
                               │
                               ↓
                    OpenSearch (9200, 102 shards)
                               │
                               ↓
                    React Dashboard (:8080)
```

---

## 2. LOG SOURCES & THEIR CHARACTERISTICS

### FortiGate Firewall (192.168.200.25)
- **Ingestion**: Syslog/UDP to Wazuh
- **Wazuh location**: IP address `192.168.200.25`
- **Rule groups**: `['local', 'syslog']`
- **Key fields**:
  ```
  data.subtype      = "webfilter" | "ips" | "virus" | "appctrl"
  data.srcip        = external attacker IP
  data.dstip        = internal destination
  data.dstuser      = user who triggered event (e.g., "VALERIA.SCERBINSCHI")
  data.hostname     = destination hostname
  data.extra_data   = device model "Jaguar_WAN_FG60F"
  data.policyid     = firewall policy number
  data.action       = "blocked" | "dropped" | "detected"
  data.attack       = attack name (e.g., "Censys.io.Scanner")
  data.url          = accessed URL
  ```
- **Severity mapping**: Wazuh rules assign `rule.level` (7-13 for FortiGate)
- **Actual data inspected**: All events have `rule.groups: ['local', 'syslog']` — the source is NOT identifiable from `location` (it's just an IP). Source must be inferred from `data.subtype`.

### Windows / Active Directory
- **Ingestion**: Wazuh agent on domain controllers → Wazuh Manager
- **Wazuh location**: `EventChannel` (not "WinEvtLog" as expected)
- **Rule groups**: `['windows', 'windows_system']`, `['windows', 'windows_application']`, `['windows', 'authentication']`
- **Key fields**:
  ```
  data.win.system.computer          = "dsiexch1.dsi.daacdigital.com"
  data.win.system.eventID           = Windows Event ID
  data.win.eventdata.TargetUserName = user account
  data.win.eventdata.IpAddress      = source IP for logon
  data.win.eventdata.LogonType      = 2 (interactive), 3 (network), 10 (RDP)
  ```
- **Actual data inspected**: No security/audit events found in recent data. Recent events are system/application (service changes, software protection). This is because the feed filters `rule.level >= 7`, and AD security events may be lower or the indexing time range doesn't include them.

### Exchange Server
- **Ingestion**: Same as Windows — Wazuh agent on Exchange servers
- **Distinguishing feature**: `data.win.system.computer` contains `"exch"` (e.g., `dsiexch1`, `dsiexch2`)
- **No dedicated Exchange events found** — Exchange monitoring may be limited or events are below level 7

### Linux / SSH
- **Ingestion**: Syslog/514 to Wazuh
- **Wazuh location**: Device IP (e.g., `10.200.131.1`)
- **Rule groups**: `['syslog', 'sshd', 'authentication_success']`
- **Key fields**: Minimal — just `rule.description` and `agent.name`

---

## 3. CURRENT ARCHITECTURE (React Frontend)

### Tech Stack
- **Build**: Vite (fast dev, Rollup production)
- **Framework**: React 18 with hooks
- **Routing**: React Router v6
- **Charts**: Recharts (AreaChart, BarChart)
- **Dates**: date-fns
- **Icons**: lucide-react
- **Server**: Custom Node.js HTTP (no Express, no deps)

### File Structure
```
src/
├── App.jsx              # Router, top-level layout
├── App.css              # Global styles + view-specific styles
├── main.jsx             # Entry point
├── utils/
│   ├── api.js           # OpenSearch proxy functions
│   ├── queries.js       # OpenSearch query builders
│   └── source.js        # Source detection utility
├── views/
│   ├── Dashboard.jsx    # Summary, charts, incident feed
│   ├── IncidentDetail.jsx  # Timeline, entities, raw JSON
│   ├── EntityInvestigation.jsx  # Pivot by IP/user/host
│   ├── Sources.jsx      # Tabbed by source type
│   └── Rules.jsx        # Rule fire counts
├── components/
│   ├── layout/
│   │   ├── TopNav.jsx
│   │   └── TimeRangePicker.jsx
│   ├── incidents/
│   │   ├── IncidentRow.jsx
│   │   └── TimelineEvent.jsx
│   └── shared/
│       ├── SeverityBadge.jsx
│       ├── EntityPill.jsx
│       └── StatusPill.jsx
└── hooks/
    └── useIncidentState.js  # Read/write /var/soc/incident_state.json
```

### API Layer (`utils/api.js`)
```js
search(index, query)     // POST /api/<index>/_search
getDocument(index, id)   // POST /api/<index>/_search with _id term query
putState(body)           // PUT /api-state/status
getState()               // GET /api-state/status
```

All requests go through the Node.js server which:
1. Handles CORS (critical — browser blocks direct OpenSearch)
2. Adds auth headers (`soc-reader`/`SocReader2026!`)
3. Proxies to OpenSearch `:9200`
4. Forwards incident state to `/var/soc/incident_state.json`

### State Management
- **No Redux/MobX** — pure React `useState`
- **No global store** — each view fetches its own data
- **Incident status**: `useIncidentState` hook reads/writes JSON file via `/api-state/status`

---

## 4. WHAT FORTISIEM DOES (Our Target Behavior)

### FortiSIEM Key Features We Need to Copy

#### A. Unified Event Normalization
FortiSIEM parses EVERY log source into a common schema with fields like:
```
srcIp, dstIp, srcHost, dstHost, user, action, deviceType, vendor
```

**Our problem**: Wazuh stores vendor-specific fields in `data.*` with different names:
- FortiGate: `data.srcip`, `data.dstip`, `data.dstuser`
- Windows: `data.win.system.computer`, `data.win.eventdata.TargetUserName`
- Linux: maybe `data.srcip` but often nothing

**What we need**: A normalization layer that maps vendor fields to common names.

#### B. Entity-Based Correlation
FortiSIEM correlates by entities across ALL sources:
```
Investigate IP 192.168.211.53:
  - FortiGate: blocked accessing malicious site (10:00)
  - Windows AD: failed logon from same IP (10:05)
  - Exchange: sent phishing email to internal user (10:15)
  → ONE TIMELINE showing all sources
```

**Our current state**: EntityInvestigation searches `data.srcip` OR `data.dstip` OR `agent.ip` — but fields are not normalized, so correlation is fragile.

#### C. Session/Transaction Correlation
FortiSIEM groups related events into "incidents" (not just Wazuh alerts):
```
Incident "Possible Lateral Movement":
  - Firewall: External IP connects to internal host
  - AD: Same host authenticates to domain controller
  - Windows: Service installed on same host
  → Correlated because they share "host X within 30 min"
```

**Our current state**: We only show Wazuh alerts. No cross-session correlation.

#### D. Dashboard Workflow
FortiSIEM dashboard:
```
Summary Dashboard
  ↓ Click "High Severity"
High Priority Events
  ↓ Click Event
Event Details + Related Events (auto-correlated)
  ↓ Click Entity (IP/User)
Entity Timeline (all events for this entity across all sources)
  ↓ Click "Create Incident"
Incident with all related events grouped
```

**Our current state**: Dashboard → Click severity badge → filtered feed → Click row → Incident Detail (±15min timeline) → Click entity → Entity Investigation

This is CLOSE to FortiSIEM but missing:
1. **Auto-correlation** — we don't auto-group related alerts into incidents
2. **Cross-entity links** — when investigating IP, show related users/hosts
3. **Source breakdown** — partially done, but needs more visual weight
4. **Incident creation** — we show individual alerts, not grouped incidents

---

## 5. WHAT WORKS RIGHT NOW

### ✅ Dashboard
- Summary badges (Critical/High/Medium/Low counts)
- Severity filtering (click badge → filter feed)
- Alert volume chart over time
- Top source IPs chart (from incident feed, limited to 50 events)
- Incident feed table with entities, source, time, status

### ✅ Incident Detail
- Full alert details with rule info
- Entity pills (IP, user, host) — clickable for investigation
- Timeline of correlated events (±15min window, by entity match)
- Raw JSON panel for debugging
- Empty state message when no correlations

### ✅ Entity Investigation
- Timeline of ALL events for an entity (IP/user/host)
- Source breakdown bar chart
- Time range picker
- Clickable rows to incident detail

### ✅ Sources View
- Tabbed by source type (FortiGate, Windows, Linux)
- Severity stats per source
- Clickable rows to incident detail

### ✅ Rules View
- Rule fire counts with severity and last fired time

---

## 6. WHAT DOESN'T WORK / WHAT'S MISSING

### 🔴 Cross-Source Correlation (Critical Gap)
**Problem**: When you investigate IP `192.168.211.53`, you only see events where that IP is literally in `data.srcip` or `data.dstip`. But:
- FortiGate events: IP is in `data.srcip`
- Windows events: IP might be in `data.win.eventdata.IpAddress` (logon source IP)
- AD events: IP might be in `data.win.eventdata.IpAddress`
- Linux events: IP might not be stored at all

**FortiSIEM solution**: All events are normalized to common `srcIp` field. One search finds all.

**Our needed fix**:
```js
// Normalize at query time
const normalizedFields = {
  ip: [
    'data.srcip',           // FortiGate, Linux
    'data.dstip',           // FortiGate
    'data.win.eventdata.IpAddress',  // Windows logon
    'agent.ip'              // Wazuh agent
  ],
  user: [
    'data.dstuser',                      // FortiGate
    'data.win.eventdata.TargetUserName', // Windows
    'data.win.eventdata.SubjectUserName' // Windows
  ],
  host: [
    'data.win.system.computer',  // Windows
    'data.hostname',             // FortiGate destination
    'data.srcname'               // Other
  ]
}
```

### 🔴 No True "Incident" Creation
**Problem**: Wazuh generates individual alerts. A real attack might generate 50+ alerts (firewall blocks, failed logons, file changes). Currently each is separate.

**FortiSIEM solution**: Groups related alerts into incidents using rules like:
- "5+ failed logons from same IP in 10 min"
- "Firewall block followed by successful logon from same IP"
- "Malware detection + lateral movement within 1 hour"

**Our needed fix**: Implement incident correlation rules in the frontend or backend.

### 🔴 Entity Graph / Matrix
**Problem**: No visual representation of relationships.

**FortiSIEM solution**: When investigating an entity, shows a graph:
```
IP 192.168.211.53
  ├── User: VALERIA.SCERBINSCHI (3 events)
  ├── Host: dsiexch1.dsi.daacdigital.com (5 events)
  └── URL: tunnel.googlezip.net (2 events)
```

**Our needed fix**: Build a relationship extraction and visualization component.

### 🔴 Missing Alert Types in Feed
**Problem**: Feed shows `rule.level >= 7`. Many Windows security events (logon failures = level 5) are hidden. But FortiGate webfilter blocks are level 7-10 and show up.

**FortiSIEM solution**: Shows ALL events, severity is just a color indicator.

**Our needed fix**: Consider lowering the threshold or making it configurable.

### 🔴 Top Source IPs is Limited
**Problem**: Only counts from 50 most recent incidents. Not a true top-10 across all alerts.

**FortiSIEM solution**: True aggregation across all data.

**Our needed fix**: The `terms` aggregation on `data.srcip` crashes OpenSearch. Need a workaround.

### 🔴 No Killing Chain / MITRE Mapping
**Problem**: No attack stage indication (Recon → Initial Access → Lateral Movement → Exfiltration).

**FortiSIEM solution**: Maps events to MITRE ATT&CK tactics.

---

## 7. RECOMMENDED ARCHITECTURE CHANGES

### Option A: Backend Correlation Engine (Recommended)
Add a Python/Node service that:
1. Polls OpenSearch for new alerts every minute
2. Groups related alerts into incidents using correlation rules
3. Stores incidents in OpenSearch or a separate index
4. Frontend queries incidents instead of raw alerts

**Pros**: Powerful, scalable, can use complex temporal logic  
**Cons**: More infrastructure, harder to deploy on air-gapped server

### Option B: Frontend Correlation (Faster to implement)
Keep everything in React but enhance:
1. Query builder that searches multiple entity fields
2. Client-side grouping of related alerts
3. Relationship extraction from event data

**Pros**: No backend changes, works with current architecture  
**Cons**: Limited by browser memory, can't process large datasets

### Option C: Hybrid (Best for now)
1. Enhance frontend queries to properly correlate across fields
2. Add "Suggested Incidents" panel that groups alerts client-side
3. If performance is good, keep it. If not, plan backend engine.

---

## 8. SPECIFIC CORRELATION RULES TO IMPLEMENT

### Rule 1: Multi-Source Entity Correlation
When investigating ANY entity, search ALL possible field locations:
```
Investigate IP 192.168.211.53:
  Search: data.srcip:192.168.211.53
       OR data.dstip:192.168.211.53
       OR data.win.eventdata.IpAddress:192.168.211.53
       OR agent.ip:192.168.211.53
```

### Rule 2: Temporal Proximity
Group alerts within 30 minutes that share ANY entity:
```
Alert A: FortiGate block srcip=192.168.211.53 at 10:00
Alert B: Windows failed logon IpAddress=192.168.211.53 at 10:05
Alert C: AD account lockout TargetUserName=VALERIA at 10:08
→ Group as "Possible Compromise: 192.168.211.53"
```

### Rule 3: Kill Chain Stage Detection
```
If FortiGate IPS alert (recon/scan) 
  → followed by successful Windows logon from same IP within 30 min
  → followed by process creation on target host
→ Stage: "Initial Access → Lateral Movement"
```

### Rule 4: User-IP Relationship
Track which users appear with which IPs over time:
```
User VALERIA normally logs in from 192.168.1.100
Today logged in from 66.132.186.164 (external)
→ Flag as "Unusual location"
```

---

## 9. FORTISIEM DASHBOARD CONCEPTS TO COPY

### Dashboard Layout (FortiSIEM-style)
```
┌─────────────────────────────────────────┐
│ [Logo] Summary | Incidents | Rules | Sources |
├─────────────────────────────────────────┤
│  [CRIT 0] [HIGH 0] [MED 892] [LOW 106k] │ ← Summary badges
├─────────────────────────────────────────┤
│  Alert Volume (AreaChart)    │ Top IPs   │
│  over 24h                    │ (BarChart)│
├─────────────────────────────────────────┤
│  [Incidents Table]                      │
│  (grouped by correlation, not raw       │
│   individual alerts)                    │
└─────────────────────────────────────────┘
```

### Incident Detail (FortiSIEM-style)
```
┌─────────────────────────────────────────┐
│ < Dashboard  >  Incident #12345           │
├─────────────────────────────────────────┤
│  SEVERITY: HIGH                         │
│  "Possible Lateral Movement"              │
│  Created: 2026-05-29 10:00               │
├───────────┬───────────────┬─────────────┤
│ ENTITIES  │ TIMELINE      │ RAW JSON    │
│           │               │             │
│ IP: ...   │ 10:00 FG      │ {...}       │
│ User: ... │ 10:05 AD      │             │
│ Host: ... │ 10:10 Win     │             │
│           │               │             │
└───────────┴───────────────┴─────────────┘
```

### Entity Investigation (FortiSIEM-style)
```
┌─────────────────────────────────────────┐
│ Entity: 192.168.211.53 (IP)             │
├─────────────────────────────────────────┤
│ [Timeline] [Relationships] [Map]          │
├─────────────────────────────────────────┤
│                                         │
│  Timeline:                              │
│  ├─ 10:00 FortiGate: Blocked URL        │
│  ├─ 10:05 AD: Failed logon             │
│  ├─ 10:08 Exchange: Phishing received    │
│  └─ 10:15 Windows: Process created      │
│                                         │
│  Related Entities:                      │
│  ├── User: VALERIA (3 events)           │
│  ├── Host: dsiexch1 (5 events)          │
│  └── URL: tunnel.googlezip.net          │
│                                         │
└─────────────────────────────────────────┘
```

---

## 10. NEXT AI DEVELOPER — RECOMMENDED TASKS

### Immediate (Day 1)
1. **Fix entity correlation queries** to search ALL possible field locations for each entity type
2. **Add "Related Entities" panel** to EntityInvestigation (show users, hosts, URLs linked to the primary entity)
3. **Implement client-side incident grouping** — group alerts within 30min sharing any entity

### Short Term (Week 1)
4. **Build relationship graph** — simple adjacency list showing entity connections
5. **Add MITRE ATT&CK mapping** — map Wazuh rule groups to tactics
6. **Enhance Sources view** — add top rules, top entities per source
7. **Implement time-based pivot** — "show all events ±30min from this event"

### Medium Term (Month 1)
8. **Build backend correlation service** (Python + cron or Node.js worker)
9. **Create incident index** in OpenSearch for pre-computed incidents
10. **Add threat intelligence enrichment** — check IPs against abuse.ch, virustotal
11. **Implement playbooks** — auto-suggest investigation steps based on alert type

### UI/UX Improvements
12. **Copy FortiSIEM dashboard layout** exactly — don't reinvent
13. **Add event grouping** in timeline (collapse repeated events)
14. **Add export/report generation** (PDF incident report)
15. **Add real-time alerts** — WebSocket or polling for new events

---

## 11. CRITICAL TECHNICAL NOTES

### OpenSearch 102 Shards Problem
The `wazuh-alerts-*` index has 102 shards. `terms` aggregation on `data.srcip` crashes with `array_index_out_of_bounds_exception`. **Workaround**: Client-side counting from limited result set. **Real fix**: Reindex with fewer shards, or use `composite` aggregation.

### CORS is Mandatory
Browser blocks direct OpenSearch access. The Node.js proxy MUST handle `OPTIONS` preflight. See `server-pure.js` lines 117-129.

### Field Name Case Sensitivity
OpenSearch field names are case-sensitive:
- `data.win.eventdata.TargetUserName` ✓ (correct)
- `data.win.eventdata.targetUserName` ✗ (wrong — returns nothing)

### Data Availability
Recent data (last 24h) may not contain AD security events. Lower `rule.level` threshold to see more, or expand time range to 7 days.

### Deployment Process
```bash
# Local build
npm run build

# Transfer and deploy (air-gapped)
pscp -r dist wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/
ssh wazuhadmin@10.200.131.63 "cd /home/wazuhadmin/daac-soc-ui && docker rm -f daac-soc-ui && docker build -t daac-soc-ui . && docker run -d --name daac-soc-ui --network single-node_default -p 8080:8080 -v /var/soc:/var/soc --restart unless-stopped daac-soc-ui:latest"
```

---

## 12. FILES THE NEXT DEVELOPER MUST READ

1. `src/utils/source.js` — How we detect source types from raw events
2. `src/utils/queries.js` — All OpenSearch query builders
3. `src/utils/api.js` — API layer and auth
4. `src/views/Dashboard.jsx` — Main dashboard logic
5. `src/views/IncidentDetail.jsx` — Timeline correlation logic
6. `src/views/EntityInvestigation.jsx` — Entity pivot view
7. `server-pure.js` — Backend proxy (CORS critical)
8. `src/App.css` — All styling

---

## 13. CONTACT / CONTEXT

- **User**: Adrian Manole, DAAC Digital SOC team
- **Environment**: Air-gapped, no internet on server
- **Wazuh version**: 4.x (single-node deployment)
- **OpenSearch**: Running in Docker, 9200 exposed internally
- **Authentication**: `soc-reader`/`SocReader2026!` (read-only)
- **State persistence**: `/var/soc/incident_state.json` (file-based, no DB)

The user wants FortiSIEM-level correlation and investigation capabilities. They have the data (FortiGate, AD, Exchange, Linux). The Wazuh rules are generating alerts. What's missing is the **correlation intelligence layer** that connects the dots across sources and time.
