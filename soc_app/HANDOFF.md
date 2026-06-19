# DAAC SOC UI — Developer Handoff Document

> Created: 2026-05-29  
> Project: Phase 3 — Custom Incident Investigation React Dashboard  
> Server: Air-gapped Ubuntu, Docker, node:20-alpine  
> OpenSearch: 102 shards, `single-node-wazuh.indexer-1:9200`  
> App URL: `http://10.200.131.63:8080`

---

## What Was Built

A React 18 + Vite + React Router + Recharts dashboard with the following views:

| View | Path | Status |
|------|------|--------|
| Dashboard (Incident Feed) | `/` | **Functional** |
| Incident Detail | `/incident/:id` | **Functional** |
| Entity Investigation | `/entity/:type/:value` | Scaffolded, untested |
| Sources (AD, Checkpoint, FortiGate, Exchange) | `/sources` | Scaffolded, untested |
| Rules | `/rules` | **Functional** |
| Investigate | `/investigate` | Scaffolded, untested |

### Architecture
- **Frontend**: React 18, Vite, React Router, Recharts, date-fns, lucide-react
- **Backend**: Pure Node.js HTTP server (`server-pure.js`), no npm deps
- **API Proxy**: `/api/*` → OpenSearch (`soc-reader`/`SocReader2026!`)
- **State API**: `/api-state/*` → `/var/soc/incident_state.json` (PUT/GET)
- **Deployment**: Local build → `pscp` to air-gapped server → Docker build/run

---

## CRITICAL BUGS FIXED TODAY

### 1. Nested Object Access Bug (Systemic)
**Problem**: Code used `doc._source['data.srcip']` which looks for a literal key, not a nested path. Returns `undefined`.
**Fix**: Changed to `doc._source.data?.srcip` across all components.
**Files fixed**: Dashboard, IncidentRow, IncidentDetail, TimelineEvent, EntityInvestigation, Sources, Rules, queries.js

### 2. CORS Preflight Blocking API Calls
**Problem**: Browser `OPTIONS` requests were proxied to OpenSearch which didn't respond with CORS headers.
**Fix**: Added `OPTIONS` handler in `server-pure.js` returning `204` with CORS headers.

### 3. Wildcard Document Retrieval Fails
**Problem**: `GET /wazuh-alerts-*/_doc/<id>` doesn't support wildcards → 404.
**Fix**: Changed `getDocument()` to `POST /_search` with `_id` term query.

### 4. Missing CSS for Dashboard and Incident Detail
**Problem**: `App.css` only had basic styles. Views rendered as unstyled blocks.
**Fix**: Added comprehensive CSS for dashboard layout, incident detail 3-column grid, timeline, raw JSON.

---

## WHAT STILL NEEDS WORK

### A. Source/Entity Detection (Partially Fixed)

**Current State**: After data inspection, `detectSource()` now uses:
- `data.subtype` (`webfilter`, `ips`, `virus`) → FortiGate
- `rule.groups` includes `'windows'` → Windows/Exchange
- `rule.groups` includes `'syslog'` → Linux

**What we found in actual data**:
- FortiGate: `location: 192.168.200.25` (IP, not "fortigate"), `data.subtype: webfilter/ips`, `data.dstuser: VALERIA.SCERBINSCHI`
- Windows: `location: EventChannel`, `data.win.system.computer: dsiexch1.dsi.daacdigital.com`
- Linux/SSH: `location: 10.200.131.1`, `rule.groups: ['syslog', 'sshd']`
- **NO Checkpoint or Exchange-specific events found in recent data** — these may need different query patterns

**Remaining Issues**:
- Verify source detection works for all event types after hard refresh
- Checkpoint source detection is placeholder — no actual Checkpoint data found to test against
- Exchange events may just be Windows events from Exchange servers — need to verify

### B. Event Timeline on Incident Detail

**Current State**: Fixed undefined `should` clauses, now falls back to time-window-only query.

**Remaining Issues**:
- ±5 minute window is very narrow. If no events share the same IP/agent in that window, timeline is empty
- **Need**: Widen window, or show "No correlated events" message, or change correlation strategy
- **FortiSIEM-style**: Show ALL events from same source in same time bucket, not just same IP

### C. Top Source IPs Chart

**Current State**: Workaround — counts IPs from 50 most recent incident documents client-side.

**Limitation**: Not a true aggregation across all alerts. Just top IPs in the visible feed.

**Real fix needed**: The `terms` aggregation on `data.srcip` crashes OpenSearch with `array_index_out_of_bounds_exception` across 102 shards. Need to either:
- Fix OpenSearch (not possible from app)
- Query fewer indices
- Use a different field
- Accept the workaround

### D. Missing Views CSS

**Dashboard**: ✅ Styled  
**Incident Detail**: ✅ Styled  
**Entity Investigation**: ⚠️ No view-specific CSS  
**Sources**: ⚠️ No view-specific CSS  
**Rules**: ⚠️ Minimal styling (uses shared `incident-table`)  
**Investigate**: ⚠️ No view-specific CSS

### E. Drill-Down Investigation Dashboard (The Big Feature)

**What the user wants**: FortiSIEM-style investigation flow:

```
Dashboard Summary (counts by severity)
    ↓ Click "High"
Filtered Incident Feed (only high severity)
    ↓ Click an incident
Incident Detail with timeline + correlated events
    ↓ Click an entity (IP, user, host)
Entity Investigation (timeline of ALL events for that entity)
    ↓ Pivot to another entity or source
Source-specific view (FortiGate, AD, etc.)
```

**Current Implementation Gaps**:

1. **Summary badges don't filter**: Clicking a severity badge on Dashboard navigates to `/` with `state: { levelFilter: sev }`, but Dashboard doesn't read or apply this filter.

2. **No filtered incident feed view**: Need a view that shows only events matching a filter (severity, source, rule, entity).

3. **Entity Investigation is basic**: Shows a table of events for an entity, but no:
   - Severity breakdown chart
   - Source breakdown
   - Time distribution
   - Correlation graph

4. **Sources view is tab-only**: Shows events by source type, but no:
   - Summary counts per source
   - Top rules per source
   - Top entities per source

5. **No cross-entity correlation**: If you investigate IP `192.168.211.53`, you can't see what users were active on that IP, or what hosts it touched.

---

## TECHNICAL CONTEXT FOR NEXT DEVELOPER

### OpenSearch Field Mapping (What We Learned)

```
// FortiGate events
{
  location: "192.168.200.25",     // Device IP, not text
  rule.groups: ["local", "syslog"],
  data.subtype: "webfilter",       // "ips", "virus", "appctrl"
  data.srcip: "192.168.211.53",
  data.dstip: "185.212.8.92",
  data.dstuser: "VALERIA.SCERBINSCHI",  // ACTUAL USER
  data.hostname: "185.212.8.92",   // DESTINATION hostname
  data.extra_data: "Jaguar_WAN_FG60F",
  data.devicevendor: null          // NOT always present
}

// Windows/AD events
{
  location: "EventChannel",
  rule.groups: ["windows", "windows_system"],
  data.win.system.computer: "dsiexch1.dsi.daacdigital.com",
  data.win.eventdata.TargetUserName: null,  // Usually empty for system events
  data.win.eventdata.SubjectUserName: null
}

// SSH/Linux events
{
  location: "10.200.131.1",
  rule.groups: ["syslog", "sshd", "authentication_success"]
}
```

### Key Files

| File | Purpose |
|------|---------|
| `src/utils/source.js` | Source detection logic (`detectSource`, `getSourceLabel`) |
| `src/utils/api.js` | API wrapper (`search`, `getDocument`) |
| `src/utils/queries.js` | OpenSearch query builders |
| `src/views/Dashboard.jsx` | Main dashboard with summary, charts, feed |
| `src/views/IncidentDetail.jsx` | Incident detail with timeline |
| `src/views/EntityInvestigation.jsx` | Entity pivot view |
| `src/views/Sources.jsx` | Tabbed source views |
| `src/views/Rules.jsx` | Rules fired view |
| `src/components/incidents/IncidentRow.jsx` | Feed table row |
| `src/components/incidents/TimelineEvent.jsx` | Timeline event card |
| `src/App.css` | Global + view-specific CSS |
| `server-pure.js` | Node.js static file server + API proxy |

### Deployment Process

```bash
# Local (Windows with portable Node.js)
$env:PATH = "$env:TEMP\node\node-v20.14.0-win-x64;$env:PATH"
npm run build

# Transfer to server
pscp -pw "fWGGuwQSf0mFaTQmfglF" -r -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" dist wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/

# On server
rm -rf /home/wazuhadmin/daac-soc-ui/dist
docker rm -f daac-soc-ui
docker build -t daac-soc-ui:latest .
docker run -d --name daac-soc-ui --network single-node_default -p 8080:8080 -v /var/soc:/var/soc --restart unless-stopped daac-soc-ui:latest
```

### OpenSearch Auth
- Read-only user: `soc-reader` / `SocReader2026!`
- Admin (for direct queries): `admin` / `SecretPassword`
- Index pattern: `wazuh-alerts-*`

---

## RECOMMENDED PRIORITY ORDER FOR NEXT WORK

### P1: Fix Dashboard Summary Badge Filtering
- Read `location.state.levelFilter` in Dashboard
- Apply `rule.level` filter to incident feed query
- Update summary badges to navigate to filtered view

### P2: Add "No Correlated Events" Empty State
- In IncidentDetail timeline panel, show message when `timeline.length === 0`
- Consider widening time window or changing correlation strategy

### P3: Entity Investigation Enhancement
- Add severity breakdown bar (like FortiSIEM)
- Add source type distribution
- Add "pivot to related entities" feature

### P4: Sources View Enhancement
- Add summary counts per source tab
- Add top rules per source
- Add entity breakdown per source

### P5: CSS for Remaining Views
- EntityInvestigation view-specific grid and panel styles
- Sources tab panel styles
- Investigate search page styles

### P6: Cross-Entity Correlation
- When investigating an IP, show related users and hosts
- Build relationship graph or matrix

---

## FILES CREATED TODAY

- `src/utils/source.js` — Source detection utility
- `src/utils/api.js` — Fixed `getDocument` for wildcard indices
- `src/utils/queries.js` — Fixed timeline query, expanded `_source` fields
- `src/views/Dashboard.jsx` — `Promise.allSettled`, client-side IP counting
- `src/views/IncidentDetail.jsx` — Fixed nested field access, added source display
- `src/views/IncidentRow.jsx` — Fixed entities, added `dstuser`/`srcuser`/`computer`
- `src/views/TimelineEvent.jsx` — Fixed nested field access
- `src/App.css` — Added dashboard + incident detail styles
- `server-pure.js` — Added CORS OPTIONS handler

## TESTING NOTES

After any deploy, always:
1. Hard refresh browser (`Ctrl + Shift + R`)
2. Check console for 500 errors
3. Verify each severity level shows correct source labels
4. Click an incident → verify detail page loads with timeline
5. Click an entity pill → verify entity investigation works
