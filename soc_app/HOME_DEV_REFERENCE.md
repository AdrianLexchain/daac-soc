# DAAC SOC Platform — Complete Home Development Reference

## 1. System Architecture
```
Wazuh Agents (FortiGate, CheckPoint, AD, Exchange, Windows, Linux)
    ↓ syslog/EventChannel
Wazuh Manager → OpenSearch [wazuh-alerts-*]
                    ↓ (every 3s)
            Correlation Engine → Redis (IP↔User bindings)
                    ↓
            OpenSearch [soc-incidents] (create/update incidents)
                    ↓
            server-pure.js :8080 (serves React dist/ + proxies API)
                    ↓
            Browser (React SPA)
```
- Server: `10.200.131.63`, **air-gapped** (no internet)
- Docker: `daac-soc-ui` (node:20-alpine), `single-node-wazuh.indexer-1` (OpenSearch), `soc-redis` (Redis)
- Two processes in daac-soc-ui container: `server-pure.js` (HTTP) + `correlation-engine.js` (background)

## 2. Infrastructure
**Dockerfile** copies pre-built `dist/` + backend JS files. Does NOT run npm build.
**start.sh**: `node server-pure.js & node correlation-engine.js & wait`
**Volumes**: `/var/soc/` (engine_state.json, engine_metrics.json, incident_state.json)
**Docker compose path**: `/home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml`

## 3. OpenSearch Indices & Auth

### wazuh-alerts-* (daily rolling, written by Wazuh)
- Pattern: `wazuh-alerts-4.x-YYYY.MM.DD`
- Read auth: `soc-reader:SocReader2026!` (Base64: `c29jLXJlYWRlcjpTb2NSZWFkZXIyMDI2IQ==`)
- Write auth: `soc-writer:SocWriter2026!` (Base64: `c29jLXdyaXRlcjpTb2NXcml0ZXIyMDI2IQ==`)
- Connection: HTTPS, self-signed cert (`rejectUnauthorized: false`)

### soc-incidents (single index, read/write)
- Write auth: `soc-writer:SocWriter2026!`
- Documents: `type: "incident"` (correlated incidents), `type: "stats"` (ID: `GLOBAL_STATS`)

### Redis
- URL: `redis://soc-redis:6379`
- AD IP↔User bindings (Event 4624 → create, 4634 → invalidate)
- Suppression patterns (7-day TTL)

## 4. Alert Document Schemas

Base: `{ timestamp, @timestamp, rule:{id,level,description,groups}, agent:{name,id,ip}, location, data:{...} }`

### 4.1 FortiGate
**Detect**: `data.subtype` ∈ {webfilter,ips,virus,appctrl,anomaly,emailfilter} OR `data.extra_data` ~ "FG"/"forti" OR `location`="192.168.200.25" OR `data.type` ∈ {utm,traffic,event}
```json
{
  "rule": { "id": "100114", "level": 5, "description": "FortiGate: URL blocked — denied category in policy.", "groups": ["firewall","web"] },
  "agent": { "name": "wazuh-manager", "id": "000" },
  "location": "192.168.200.25",
  "data": { "subtype": "webfilter", "type": "utm", "srcip": "192.168.5.132", "dstip": "44.192.201.219", "user": "TATIANA.DIMITROVA", "action": "blocked", "url": "https://tunnel.googlezip.net/path", "hostname": "tunnel.googlezip.net", "extra_data": "FG200E-serial" }
}
```
Rule IDs: `100114` (URL blocked), `100115` (IPS), `100116` (anomaly). Actions: `blocked`/`allowed`/`detected`/`passthrough`. Key fields: `data.srcip`, `data.dstip`, `data.user`, `data.url`

### 4.2 CheckPoint
**Detect**: `location`="192.168.200.100" OR `rule.description` ~ "checkpoint"
```json
{
  "rule": { "id": "100116", "level": 5, "description": "CheckPoint: Packet dropped by firewall rule.", "groups": ["firewall"] },
  "agent": { "name": "wazuh-manager", "id": "000" },
  "location": "192.168.200.100",
  "data": { "srcip": "192.168.5.132", "dstip": "52.0.252.191", "action": "drop" }
}
```
Rule IDs: `100116` (drop), `100117` (reject). Actions: `drop`/`reject`/`accept`

### 4.3 Active Directory
**Detect**: `agent.name` starts with "dsi-dc"/"dc" OR (groups has "windows"+"authentication"/"security" + NOT computer ~ "exch")
```json
{
  "rule": { "id": "60106", "level": 5, "description": "Windows: Successful logon.", "groups": ["windows","authentication_success","security"] },
  "agent": { "name": "dsi-dc01", "id": "010" },
  "data": { "win": { "system": { "computer": "DC01.dsi.daacdigital.com", "eventID": "4624", "eventName": "An account was successfully logged on" }, "eventdata": { "TargetUserName": "CRISTIAN.MAZUR", "SubjectUserName": "CRISTIAN.MAZUR", "IpAddress": "192.168.5.107", "WorkstationName": "DESKTOP-ABC", "LogonType": "3" } } }
}
```
Event IDs: `4624` (logon→Redis binding), `4625` (failed→brute force), `4634` (logoff→invalidate binding), `4720` (account created), `4732` (member added to group). Groups: `windows`, `authentication_success`, `authentication_failed`, `security`, `logon_success`

### 4.4 Exchange
**Detect**: `agent.name` starts with "dsiexch" OR (groups has "windows" + computer ~ "exch")
```json
{
  "rule": { "id": "61104", "level": 3, "description": "Service startup type was changed", "groups": ["windows"] },
  "agent": { "name": "dsiexch1" },
  "data": { "win": { "system": { "computer": "dsiexch1.dsi.daacdigital.com", "eventID": "7040" }, "eventdata": { "param1": "MSExchangeIS" } } }
}
```
Agent names: `dsiexch1`, `dsiexch2`, `dsilexch1`

### 4.5 Linux/Syslog
**Detect**: groups has "syslog" + not CheckPoint
```json
{ "rule": { "id": "5710", "level": 5, "description": "sshd: multiple failed logins", "groups": ["syslog","sshd"] }, "data": { "srcip": "10.200.128.50", "dstuser": "root" } }
```

## 5. Incident Document Schema

```json
{
  "type": "incident",
  "incident_id": "INC-20260605-204FC9",
  "title": "Cross-source: 192.168.5.107 (CheckPoint + FortiGate)",
  "severity": "low", "severity_score": 4,
  "status": "open",
  "rule_type": "cross_source",
  "kill_chain_stage": "Multiple Stages",
  "mitre_tactic": "unmapped",
  "alert_count": 16,
  "alert_ids": ["id1", "id2"],
  "entities": {
    "ips": ["192.168.5.107", "44.192.201.219"],
    "users": ["TATIANA.DIMITROVA"],
    "hosts": ["cp-mgmt"], "urls": [],
    "source_ips": ["192.168.5.107"],
    "source_users": ["TATIANA.DIMITROVA"]
  },
  "sources": ["checkpoint", "fortigate"],
  "first_seen": "2026-06-05T16:09:57.000Z",
  "last_seen": "2026-06-05T16:10:16.000Z",
  "created_at": "...", "updated_at": "...",
  "stats": { "top_rules": [{ "id": "100116", "description": "...", "count": 14 }], "severity_breakdown": { "critical": 0, "high": 0, "medium": 0, "low": 16 } },
  "analyst_notes": null, "resolution": null
}
```
- `incident_id`: `INC-YYYYMMDD-{6-char hex}`
- `rule_type`: `lateral_movement`|`cross_source`|`account_compromise`|`brute_force`|`recon`|`firewall_drops`|`host_cluster`|`entity_cluster`|`endpoint_activity`
- `kill_chain_stage`: `Credential Access`|`Lateral Movement`|`Reconnaissance`|`Defense Evasion`|`Multiple Stages`|`Monitoring`|`Initial Access`
- `entities.source_ips`: internal IPs (merge keys)
- `entities.source_users`: authenticated users (merge keys)
- `sources`: `fortigate`|`checkpoint`|`ad`|`exchange`|`windows`|`linux`

## 6. Source Detection Logic

Order matters — first match wins:
1. `data.subtype` ∈ {webfilter,ips,virus,appctrl,anomaly,emailfilter} → **fortigate**
2. `data.extra_data` ~ "fg"/"forti" → **fortigate**
3. `location` = "192.168.200.25" → **fortigate**
4. `location` = "192.168.200.100" → **checkpoint**
5. `data.type` ∈ {utm,traffic,event} → **fortigate**
6. `agent.name` starts with "dsiexch" → **exchange**
7. `agent.name` starts with "dsi-dc"/"dc" → **ad**
8. groups has "windows": computer ~ "exch" → **exchange** / groups has "authentication"/"security" → **ad** / else → **windows**
9. groups has "syslog": desc ~ "checkpoint" → **checkpoint** / else → **linux**
10. desc ~ "checkpoint" → **checkpoint**
11. fallback → **wazuh**

Labels: fortigate→FortiGate, checkpoint→CheckPoint, ad→AD, exchange→Exchange, windows→Windows, linux→Linux

## 7. Entity Normalization

### normalizeAlert() — sets `alert._n`
| Field | Priority |
|-------|----------|
| source_ip | `data.srcip` → `data.win.eventdata.IpAddress` → `location` |
| dest_ip | `data.dstip` → null |
| user | `data.user` → `data.win.eventdata.TargetUserName` → `data.win.eventdata.SubjectUserName` |
| host | `data.hostname` → `data.win.system.computer` → `agent.name` |
| domain | `data.hostname` → `data.url` |
| action | `data.action` |
| event_id | `data.win.system.eventID` |
| source | `agent.name` → `location` |
| is_internal_source | true if source_ip is RFC1918 |

### normalizeEntities() — for incident merging
Returns: `{ips, users, hosts, urls, source_ips (internal only), source_users (non-noise only), external_ips, all}`

### Entity extraction fields (frontend entities.js)
- **IP**: `data.srcip`, `data.dstip`, `agent.ip`, `data.win.eventdata.IpAddress`
- **User**: `data.win.eventdata.TargetUserName`, `SubjectUserName`, `data.dstuser`, `data.srcuser`
- **Host**: `data.win.system.computer`, `data.win.eventdata.WorkstationName`, `data.hostname`, `data.srcname`

## 8. Noise Filtering
- **Noise IPs**: 8.8.8.8, 1.1.1.1, 208.67.222.222, 9.9.9.9, + cloud/CDN suffixes (.cloudfront.net, .amazonaws.com, etc.)
- **Noise domains**: google.com, microsoft.com, office365.com, akamai.net, cloudflare.com, grammarly.io, sentry.io, spotify.com, etc.
- **Noise users**: system, network service, local service, anonymous logon, machine accounts (ending `$`)
- **Infrastructure IPs** (excluded from clustering): 192.168.120.1/.2, 192.168.18.53, 10.200.128.1/.2, 10.200.131.1, any .1/.2/.254 in private subnets

## 9. Correlation Engine Pipeline

Runs every **3 seconds**:
1. Fetch new alerts from `wazuh-alerts-*` (since last processed timestamp)
2. Normalize all alerts (`normalizeAlert`)
3. Store AD logon bindings in Redis (4624→create lease, 4634→invalidate)
4. Enrich alerts from Redis (resolve IP→user)
5. Check suppression (skip suppressed)
6. Validate timestamps
7. Deduplicate (same source_ip + rule_id + source)
8. **Run 4-stage correlation pipeline**
9. Upsert incidents (create or merge)
10. Compute global stats

### Stage 1: Targeted Rules (highest priority)

| Rule | Priority | Trigger | rule_type | Kill Chain | MITRE |
|------|----------|---------|-----------|------------|-------|
| Lateral Movement | 80 | FW block/drop + auth success from same IP within 30min | `lateral_movement` | Lateral Movement | T1021 |
| Account Compromise | 70 | Same user from 2+ IPs within same hour | `account_compromise` | Initial Access | T1078 |
| Brute Force | 60 | 5+ auth failures from same IP within 10min | `brute_force` | Credential Access | T1110 |
| Reconnaissance | 50 | Same IP targeting 3+ dest IPs | `recon` | Reconnaissance | T1046 |
| Firewall Drops | 40 | 5+ drop/block from same source IP | `firewall_drops` | Defense Evasion | T1562 |

### Stage 2: Cross-Source (priority 75)
Same entity (source_ip, source_user, or host) in 2+ sources within 4 hours.
Title: `Cross-source: {entity} ({SourceA} + {SourceB})`. rule_type: `cross_source`. Kill chain: `Multiple Stages`

### Stage 3: Host/Endpoint Clustering (priority 30)
2+ alerts from same Wazuh agent within 4 hours.
Title: `Host activity: {hostname}`. rule_type: `host_cluster`
Remaining AD/Exchange/Windows not consumed → `Endpoint Activity: {agent} ({N} alerts)`. rule_type: `endpoint_activity` (priority 10)

### Stage 4: Generic Entity Clustering (priority 20, LAST RESORT)
Union-Find on remaining alerts. Merges by shared source_ips, source_users, or hosts in 30-min windows.
Max cluster size: 30. Title: `Correlated activity: {primary_entity}`. rule_type: `entity_cluster`

### Severity Calculation
```
effective_level = max(rule_level of all alerts)
if alert_count >= 100: effective_level = max(effective_level, 11)  // at least HIGH
if alert_count >= 50:  effective_level = max(effective_level, 7)   // at least MEDIUM
severity = >=15 → critical, >=11 → high, >=7 → medium, else → low
```

### Incident Merging
Search for existing OPEN incident within 4h window sharing ANY source_ip or source_user.
If found: merge alert_ids, entities, sources; take higher severity; extend time range; promote metadata if incoming rule has higher priority; merge stats.

### Suppression
- UI triggers: POST `/api/incidents/:id/suppress`
- Redis keys (7-day TTL): `suppress:{ruleId}:{ip}`, `suppress:*:{ip}`, `suppress:user:{username}`
- Incident marked: status=closed, resolution=false_positive

## 10. API Endpoints (server-pure.js :8080)

All require Basic Auth: `soc-admin:SocAdmin2026!`. Rate limited: 120 req/min per IP.

### GET /health
```json
{ "status": "ok", "uptime_seconds": 3600, "server": { "pid": 8, "memory_mb": 54 }, "engine": { "last_processed": "...", "redis_connected": true }, "metrics": { "last_cycle": "...", "cycle_duration_ms": 45, "alerts_processed": 1500, "incidents_created": 25, "incidents_updated": 10, "errors": 0 } }
```

### PATCH /api/incidents/{id}
Body (any): `{ "status": "closed", "analyst_notes": "...", "severity": "low", "resolution": "false_positive" }`
Writes to OpenSearch `soc-incidents/_update/{id}`.

### POST /api/incidents/{id}/suppress
1. Fetches incident for source_ips/users
2. Stores Redis suppression patterns (7-day TTL)
3. Marks incident closed/false_positive
Response: `{ "ok": true, "suppressed": 3, "patterns": [...] }`

### /api/* (Proxy to OpenSearch)
Everything else proxies to OpenSearch. Auth: soc-reader for reads, soc-writer for soc-incidents writes.
- `POST /api/wazuh-alerts-*/_search` — search raw alerts
- `POST /api/soc-incidents/_search` — search incidents
- `GET /api/soc-incidents/_doc/{id}` — get incident doc

### GET/PUT /api-state/
File-based UI state at `/var/soc/incident_state.json`. GET returns JSON, PUT saves JSON.

### Static files (/*)
Serves React `dist/` from `/app/dist/`. Falls back to `index.html` for SPA routing.

## 11. Frontend API Layer (src/utils/api.js)

| Function | Method | Endpoint | Purpose |
|----------|--------|----------|---------|
| `search(index, body)` | POST | `/api/{index}/_search` | Generic OS search |
| `getDocument(index, id)` | POST | `/api/{index}/_search` (ids query) | Single doc |
| `searchIncidents(body)` | POST | `/api/soc-incidents/_search` | Search incidents |
| `getGlobalStats()` | POST | `/api/soc-incidents/_search` | GLOBAL_STATS doc |
| `patchIncident(id, fields)` | PATCH | `/api/incidents/{id}` | Update incident |
| `suppressIncident(id)` | POST | `/api/incidents/{id}/suppress` | Suppress |

## 12. Frontend Queries (src/utils/queries.js)

### summaryCountsQuery(timeRange)
Alert count by severity. Index: `wazuh-alerts-*`. Agg: `by_severity` (range on `rule.level`: low 1-7, medium 7-11, high 11-15, critical 15+)

### alertVolumeQuery(timeRange)
Volume over time with severity breakdown. Intervals: 5m (1h), 15m (4h), 1h (24h)

### topSourceIPsQuery(timeRange)
Top 10 source IPs with `rule.level >= 7`. Agg: `top_ips` (terms on `data.srcip`)

### topRuleCategoriesQuery(timeRange)
Top 8 rule groups with `rule.level >= 7`. Agg: `by_group` (terms on `rule.groups`)

### SOURCE_FILTERS (used to filter by source type in all queries)
- **fortigate**: data.subtype in {webfilter,ips,...} OR data.extra_data ~ FG/forti OR location=192.168.200.25 OR data.type in {utm,traffic,event}
- **checkpoint**: location=192.168.200.100 OR desc ~ checkpoint
- **exchange**: agent.name ~ dsiexch OR (groups=windows + computer ~ exch)
- **ad**: agent.name ~ dsi-dc/dc OR (groups=windows+authentication/security + NOT exch)
- **windows**: groups=windows + NOT ad/exchange
- **linux**: groups=syslog + NOT windows + NOT checkpoint

### incidentFeedQuery(timeRange, filters)
Dashboard feed. Size: 50, sorted by timestamp desc. Filters: source, ruleId, search (multi_match), level range.

### incidentTimelineQuery(incident)
Alerts within ±30min of raw alert sharing entities. Uses `buildCrossSourceShould()`. Size: 200, sorted by timestamp asc.

### incidentAlertsQuery(alertIds)
Fetches specific alert docs by OpenSearch IDs (for correlated incidents).

### incidentListQuery(timeRange, filters)
Lists incidents from `soc-incidents`. Filters: severity, status, source, ruleId, search. Size: 100, sorted by last_seen desc.

### entityTimelineQuery(entityType, entityValue, timeRange)
All alerts for a specific entity. Fields checked per type:
- IP: data.srcip, data.dstip, agent.ip, data.win.eventdata.IpAddress
- User: TargetUserName, SubjectUserName, dstuser, srcuser
- Host: data.win.system.computer, data.hostname, data.srcname

### sourceViewQuery(sourceKey, timeRange)
100 alerts filtered by source type.

### ruleFireCountsQuery(timeRange)
Rule fire counts with description + last_fired timestamp.

## 13. Frontend Components & Views

### Views (Pages/Routes)
| View | Route | File | Purpose |
|------|-------|------|---------|
| Dashboard | `/` | `views/Dashboard.jsx` | Incident list, severity/source filters, time range, auto-refresh |
| IncidentDetail | `/incident/:id` | `views/IncidentDetail.jsx` | 3-panel: entities, timeline, summary. Correlation evidence bar |
| Investigate | `/investigate` | `views/Investigate.jsx` | Advanced search: index selector, free-text, query templates |
| EntityInvestigation | `/entity/:type/:value` | `views/EntityInvestigation.jsx` | All events for a specific IP/user/host |
| Sources | `/sources` | `views/Sources.jsx` | Per-source alert views |
| Rules | `/rules` | `views/Rules.jsx` | Rule fire counts and descriptions |

### Components
| Component | File | Purpose |
|-----------|------|---------|
| TopNav | `components/layout/TopNav.jsx` | Nav bar |
| TimeRangePicker | `components/layout/TimeRangePicker.jsx` | Time range selector (1h/4h/24h) |
| IncidentCard | `components/incidents/IncidentCard.jsx` | Correlated incident card |
| IncidentRow | `components/incidents/IncidentRow.jsx` | Non-correlated alert row |
| TimelineEvent | `components/incidents/TimelineEvent.jsx` | Timeline event with expand/collapse, grouping (by rule.description, threshold ≥2) |
| SeverityBadge | `components/shared/SeverityBadge.jsx` | Color-coded severity |
| StatusPill | `components/shared/StatusPill.jsx` | Status dropdown (open/closed/FP) |
| EntityPill | `components/shared/EntityPill.jsx` | Clickable entity chip |

### Hooks
- `useIncidentState` (`hooks/useIncidentState.js`) — local incident status overrides, persisted via `/api-state/`

### Time Ranges
- `now-1h` / `now-4h` / `now-24h`

## 14. Credentials

| Service | User | Password | Usage |
|---------|------|----------|-------|
| SOC Dashboard | `soc-admin` | `SocAdmin2026!` | Basic auth for all UI/API |
| OpenSearch Read | `soc-reader` | `SocReader2026!` | Frontend proxy reads |
| OpenSearch Write | `soc-writer` | `SocWriter2026!` | Correlation engine writes |
| SSH | `wazuhadmin` | `fWGGuwQSf0mFaTQmfglF` | SCP/SFTP uploads, SSH commands |
| Wazuh Dashboard | `admin` | `SecretPassword` | Wazuh web UI at :443 |
| SSH Host Key | SHA256 | `gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0` | PuTTY verification |

### PuTTY Tools
- pscp.exe: `C:\temp\wazuh_audit\pscp.exe`
- plink.exe: `C:\temp\wazuh_audit\plink.exe`

## 15. Deployment Workflow

### 5 Steps
1. Upload files via pscp.exe to `/home/wazuhadmin/daac-soc-ui/`
2. Build & restart: `cd /home/wazuhadmin/wazuh-docker/single-node && docker compose build daac-soc-ui && docker compose up -d daac-soc-ui`
3. Check logs: `docker compose logs daac-soc-ui --tail 20`
4. Verify API: `curl -s -u soc-admin:SocAdmin2026! http://localhost:8080/health`
5. Verify dashboard: `https://10.200.131.63:8080`

### Critical Build Notes
- Dockerfile copies **pre-built `dist/`** — does NOT run `npm run build`
- Source files (.jsx, .css) must be built into dist/ before uploading
- **npm is NOT available on the server** (air-gapped)
- **node_modules on server has Windows rollup binaries** — Alpine needs `rollup-linux-x64-musl`
- To build dist/: need Node.js + npm on a machine with internet, then upload dist/

### Upload Commands
```powershell
# Upload source file
& "$env:TEMP\wazuh_audit\pscp.exe" -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" -pw "fWGGuwQSf0mFaTQmfglF" <file> wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/src/views/

# Upload backend file
& "$env:TEMP\wazuh_audit\pscp.exe" -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" -pw "fWGGuwQSf0mFaTQmfglF" <file> wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/

# Build + restart
& "$env:TEMP\wazuh_audit\plink.exe" -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" -pw "fWGGuwQSf0mFaTQmfglF" wazuhadmin@10.200.131.63 "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose build daac-soc-ui && docker compose up -d daac-soc-ui"

# Check logs
& "$env:TEMP\wazuh_audit\plink.exe" -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" -pw "fWGGuwQSf0mFaTQmfglF" wazuhadmin@10.200.131.63 "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose logs daac-soc-ui --tail 15"

# Health check
& "$env:TEMP\wazuh_audit\plink.exe" -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" -pw "fWGGuwQSf0mFaTQmfglF" wazuhadmin@10.200.131.63 "curl -s -u soc-admin:SocAdmin2026! http://localhost:8080/health"
```

## 16. Build System

### Frontend
- **Tool**: Vite 5.2.12 + React 18.3.1
- **Build**: `npm run build` (→ `vite build` → `dist/`)
- **Dev**: `npm run dev` (Vite dev server with proxy to OpenSearch)

### Dependencies
| Package | Version | Purpose |
|---------|---------|---------|
| react | ^18.3.1 | UI |
| react-dom | ^18.3.1 | React DOM |
| react-router-dom | ^6.23.1 | Routing |
| date-fns | ^3.6.0 | Date formatting |
| lucide-react | ^0.379.0 | Icons |
| recharts | ^2.12.7 | Charts |
| redis | ^4.6.14 | Backend Redis client |
| axios | ^1.7.2 | HTTP client |
| vite | ^5.2.12 | Build tool (dev) |

### vite.config.js (Dev Proxy)
```javascript
server: {
  proxy: {
    '/api': {
      target: 'https://10.200.131.63:9200',
      changeOrigin: true, secure: false,
      rewrite: (path) => path.replace(/^\/api/, ''),
      headers: { Authorization: 'Basic ' + btoa('soc-reader:SocReader2026!') }
    },
    '/api-state': { target: 'http://localhost:8080' }
  }
}
```

### CSS
- Main: `src/App.css` (all component styles)
- Tokens: `src/styles/tokens.css` (CSS variables)
- Per-component: `IncidentRow.css`, `TimeRangePicker.css`, `TopNav.css`, `EntityPill.css`, `StatusPill.css`

## 17. Home Dev Environment Setup

### Required Services (Docker Compose)
```yaml
version: '3'
services:
  opensearch:
    image: opensearchproject/opensearch:2.11.1
    environment:
      - discovery.type=single-node
      - plugins.security.disabled=true
      - OPENSEARCH_INITIAL_ADMIN_PASSWORD=YourStrongPassword123!
    ports: ["9200:9200"]
  redis:
    image: redis:7-alpine
    ports: ["6379:6379"]
```

### Code Changes for Home
Update constants in these files to point to localhost:
- `server-pure.js`: `OPENSEARCH_HOST` → `localhost`, `REDIS_URL` → `redis://localhost:6379`
- `correlation-engine.js`: Same OpenSearch/Redis host changes
- `vite.config.js`: Already proxies to `10.200.131.63:9200` — change to `localhost:9200`

### Local Dev Workflow
1. Run OpenSearch + Redis via Docker Compose
2. Run alert simulator (pushes fake alerts to local OpenSearch `wazuh-alerts-*` index)
3. Run `node correlation-engine.js` (processes alerts → creates incidents)
4. Run `node server-pure.js` (serves frontend + proxies API)
5. OR use `npm run dev` for Vite dev server with hot reload

## 18. Alert Simulator Requirements

The simulator must generate realistic Wazuh alert documents and push them to OpenSearch `wazuh-alerts-*` index.

### Alert Types to Generate

**FortiGate** (location: "192.168.200.25", agent: "wazuh-manager"):
- Webfilter blocks (rule 100114): srcip from internal pool, random URLs, user names
- IPS detections (rule 100115): Various signatures
- Traffic anomalies (rule 100116)

**CheckPoint** (location: "192.168.200.100", agent: "wazuh-manager"):
- Packet drops (rule 100116): srcip, dstip, action=drop
- Connection rejects (rule 100117)

**AD** (agent: "dsi-dc01"/"dsi-dc02"):
- Successful logons (rule 60106, event 4624): TargetUserName, IpAddress, WorkstationName, LogonType
- Failed logons (rule 60106, event 4625): For brute force scenarios
- Logoffs (rule 60106, event 4634): To invalidate Redis bindings

**Exchange** (agent: "dsiexch1"/"dsiexch2"):
- Service changes (rule 61104, event 7040)
- Windows events with computer name containing "exch"

**Correlation Patterns to Generate**:
- **Brute Force**: 5+ failed logons (4625) from same IP within 10 min
- **Lateral Movement**: FW drop from IP followed by auth success from same IP
- **Account Compromise**: Same user authenticating from 2+ different IPs
- **Cross-Source**: Same source IP appearing in both FortiGate and CheckPoint alerts
- **Reconnaissance**: Same source IP hitting 3+ different destination IPs
- **Firewall Drops**: 5+ drops from same source IP

### OpenSearch Index Setup
Create `wazuh-alerts-4.x-*` index pattern. Documents should have:
- `@timestamp` and `timestamp` fields (ISO format)
- Proper `rule.id`, `rule.level`, `rule.description`, `rule.groups`
- Source-specific `data` structure (see section 4)
- Realistic `agent.name` and `location` values

### Push Method
`POST http://localhost:9200/wazuh-alerts-4.x-2026.06.05/_doc` with alert JSON body.

---

## 19. Windows Audit Policy Configuration

These commands are applied to **every AD Domain Controller AND Exchange server** via an elevated command prompt:

```
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable
auditpol /set /subcategory:"Special Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Other Account Logon Events" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Computer Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Distribution Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Other Account Management Events" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /set /subcategory:"Process Termination" /success:enable /failure:enable
auditpol /set /subcategory:"Directory Service Access" /success:enable /failure:enable
auditpol /set /subcategory:"Directory Service Changes" /success:enable /failure:enable
auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable
auditpol /set /subcategory:"Authentication Policy Change" /success:enable /failure:enable
auditpol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable
auditpol /set /subcategory:"Other Privilege Use Events" /success:enable /failure:enable
auditpol /set /subcategory:"Removable Storage" /success:enable /failure:enable
auditpol /set /subcategory:"Central Access Policy Staging" /success:enable /failure:enable
```

### Event IDs Generated by Each Subcategory

| Subcategory | Event IDs | SOC Relevance |
|-------------|-----------|---------------|
| Logon | 4624 (success), 4625 (fail) | **HIGH** — IP↔User binding, brute force detection |
| Logoff | 4634, 4647 | **HIGH** — Invalidate Redis bindings |
| Account Lockout | 4740, 4767 | **HIGH** — Brute force indicator |
| Special Logon | 4672, 4964 | **MEDIUM** — Privilege use, admin logons |
| Other Logon/Logoff Events | 4649, 4778, 4779, 4800, 4801, 4802, 4803 | **LOW** — Screen lock/unlock, RDP reconnect |
| Credential Validation | 4776 | **MEDIUM** — NTLM auth (Kerberos bypass indicator) |
| Kerberos Auth Service | 4768 (TGT), 4772 (fail) | **HIGH** — Kerberos auth, golden ticket detection |
| Kerberos Service Ticket | 4769 (TGS), 4770, 4773 | **MEDIUM** — Service access tracking |
| Other Account Logon | 4774, 4775 | **LOW** |
| User Account Management | 4720 (create), 4722 (enable), 4723 (pwd change), 4724 (pwd reset), 4725 (disable), 4726 (delete) | **HIGH** — Account lifecycle tracking |
| Computer Account Management | 4741 (create), 4742 (change), 4743 (delete) | **MEDIUM** — Domain-joined machine tracking |
| Security Group Management | 4728 (member added), 4729 (member removed), 4732 (member added local), 4733 (member removed local) | **HIGH** — Privilege escalation detection |
| Distribution Group Management | 4746, 4747, 4751, 4752, 4756, 4757 | **LOW** |
| Other Account Management | 4781 (rename) | **MEDIUM** — Account rename tracking |
| Process Creation | 4688 | **HIGH** — Command line auditing (needs registry key) |
| Process Termination | 4689 | **LOW** |
| Directory Service Access | 4662 | **MEDIUM** — AD object access (DCSync detection) |
| Directory Service Changes | 5136, 5137, 5138, 5139, 5141 | **HIGH** — AD object modifications |
| Audit Policy Change | 4719, 4904, 4905, 4906, 4907, 4908, 4912 | **HIGH** — Tampering detection |
| Authentication Policy Change | 4716, 4739 | **MEDIUM** |
| Sensitive Privilege Use | 4673, 4674 | **MEDIUM** — SeDebugPrivilege, etc. |
| Removable Storage | 4656, 4658, 4660, 4663 | **MEDIUM** — USB/exfil detection |

## 20. Exchange-Specific Audit Configuration

These PowerShell commands are applied **only on Exchange servers** (in addition to the auditpol commands above):

### Admin Audit Logging
```powershell
Set-AdminAuditLogConfig -AdminAuditLogEnabled $true -AdminAuditLogCmdlets * -AdminAuditLogParameters * -AdminAuditLogAgeLimit 90.00:00:00
```
- Logs ALL admin cmdlets executed on Exchange
- Retention: 90 days
- Events appear in Exchange Management Shell and as Windows Event Log entries

### Mailbox Audit Logging
```powershell
Get-Mailbox -ResultSize Unlimited | Set-Mailbox -AuditEnabled $true -AuditLogAgeLimit 90 -AuditAdmin @{add="MailboxLogin","SendAs","SendOnBehalf","Create","Update","SoftDelete","HardDelete","MoveToDeletedItems","FolderBind"} -AuditDelegate @{add="SendAs","SendOnBehalf","Create","Update","SoftDelete","HardDelete","MoveToDeletedItems","FolderBind"} -AuditOwner @{add="MailboxLogin","Create","Update","SoftDelete","HardDelete","MoveToDeletedItems"}
```
- Enables per-mailbox audit for ALL mailboxes
- Admin actions: MailboxLogin, SendAs, SendOnBehalf, Create, Update, SoftDelete, HardDelete, MoveToDeletedItems, FolderBind
- Delegate actions: Same as admin
- Owner actions: MailboxLogin, Create, Update, SoftDelete, HardDelete, MoveToDeletedItems

### Transport Service Logging
```powershell
Set-TransportService $env:COMPUTERNAME -ConnectivityLogEnabled $true -MessageTrackingLogEnabled $true -TrackingLogMaxAge 30.00:00:00
```
- Connectivity log: tracks SMTP connections (IPs, HELO, etc.)
- Message tracking log: tracks message flow (sender, recipient, subject, delivery status)
- Retention: 30 days

## 21. Future Alert Types (Preparing for Expanded Logging)

When the admin team enables the above audit policies, these new alert types will start flowing into Wazuh:

### New AD Event IDs to Handle

| Event ID | Event Name | Expected Wazuh Rule Groups | Correlation Use |
|----------|-----------|---------------------------|----------------|
| 4740 | Account locked out | windows, security | Brute force escalation |
| 4767 | Account unlocked | windows, security | Admin override tracking |
| 4672 | Special privileges assigned | windows, security, privilege | Privilege escalation |
| 4720 | User account created | windows, security | Account lifecycle |
| 4726 | User account deleted | windows, security | Account lifecycle |
| 4724 | Password reset by admin | windows, security | Account compromise indicator |
| 4728 | Member added to global group | windows, security | Privilege escalation (Domain Admins, etc.) |
| 4732 | Member added to local group | windows, security | Privilege escalation (Administrators, etc.) |
| 4662 | Directory Service access | windows, security | DCSync/DCShadow detection |
| 5136 | Directory Service object modified | windows, security | AD persistence detection |
| 4719 | Audit policy changed | windows, security | Tampering/defense evasion |
| 4688 | Process created | windows, security | Command line auditing, malware execution |
| 4776 | NTLM authentication | windows, security | Kerberos bypass, pass-the-hash |
| 4768 | Kerberos TGT issued | windows, security | Authentication tracking |
| 4769 | Kerberos TGS issued | windows, security | Service access tracking |

### New Exchange Event Types

| Source | Event Type | Detection |
|--------|-----------|----------|
| Exchange Admin Audit | Admin cmdlet executed | agent.name=dsiexch*, Windows Event 25001+ |
| Exchange Mailbox Audit | SendAs/SendOnBehalf/Create/Delete | agent.name=dsiexch*, specific event IDs |
| Exchange Transport | SMTP connectivity | Connectivity logs from Transport service |
| Exchange Transport | Message tracking | Message flow logs (sender, recipient, delivery) |

### Code Changes Needed for Future Alerts

When these alerts start flowing, update:

1. **normalize.js** (`mapMitre`) — Add new rule ID → MITRE mappings:
   - 4740/4767 → T1110 (Brute Force)
   - 4720/4726 → T1098 (Account Manipulation)
   - 4728/4732 → T1098.003 (Additional Cloud/Local Roles)
   - 4662 → T1003 (OS Credential Dumping - DCSync)
   - 4688 → T1059 (Command and Scripting Interpreter)
   - 4719 → T1562.002 (Disable Windows Event Logging)

2. **correlation-engine.js** (`detectSource`) — May need new detection patterns for Exchange-specific events

3. **correlation-engine.js** (Stage 1 rules) — Add new targeted rules:
   - **Account Lockout Storm**: 3+ lockouts (4740) from same user in 5min → brute force
   - **Privilege Escalation**: 4728/4732 (member added to sensitive groups) → privilege escalation
   - **Audit Tampering**: 4719 (audit policy change) → defense evasion
   - **DCSync Detection**: 4662 with specific GUIDs → credential theft

4. **queries.js** (SOURCE_FILTERS) — Add exchange-specific filters for mailbox audit events

5. **Frontend** — New entity types if needed (e.g., mailbox names, cmdlet names)

## 22. Redis Key Formats

### IP↔User Bindings (from AD logon events)
```
ip:{ip_address}          → {"user":"CRISTIAN.MAZUR","host":"DESKTOP-ABC","timestamp":"2026-06-05T10:30:00.000Z"}
user:{username_lower}    → {"ip":"192.168.5.107","host":"DESKTOP-ABC","timestamp":"2026-06-05T10:30:00.000Z"}
host:{hostname_lower}    → {"ip":"192.168.5.107","user":"CRISTIAN.MAZUR","timestamp":"2026-06-05T10:30:00.000Z"}
```
- **TTL**: 1800 seconds (30 min), auto-renewed on each new logon
- **Max lease age**: 24 hours (86400000ms) — stale leases deleted during enrichment
- **Created on**: Event 4624 (successful logon)
- **Deleted on**: Event 4634 (logoff) or stale lease check

### Suppression Patterns (from analyst suppression)
```
suppress:{ruleId}:{ip}       → "1"     (7-day TTL)
suppress:*:{ip}              → "1"     (7-day TTL)
suppress:user:{username}     → "1"     (7-day TTL)
```

### Redis Connection
- URL: `redis://soc-redis:6379` (in-container hostname)
- No authentication required
- Home dev: `redis://localhost:6379`

## 23. Correlation Engine Configuration

All settings configurable via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENSEARCH_HOST` | `single-node-wazuh.indexer-1` | OpenSearch hostname |
| `OPENSEARCH_PORT` | `9200` | OpenSearch port |
| `OPENSEARCH_AUTH` | `Basic c29jLXdyaXRlcjpTb2NXcml0ZXIyMDI2IQ==` | Auth header (soc-writer) |
| `WAZUH_INDEX` | `wazuh-alerts-*` | Alert index pattern |
| `INCIDENT_INDEX` | `soc-incidents` | Incident index name |
| `STATE_FILE` | `/var/soc/engine_state.json` | Last processed timestamp |
| `POLL_INTERVAL_MS` | `3000` | Poll interval (ms) |
| `SLIDING_WINDOW_MIN` | `240` | How far back to look (minutes) |
| `REDIS_TTL` | `1800` | IP↔User binding TTL (seconds) |
| `MAX_LEASE_AGE_MS` | `86400000` | Max age for Redis leases (24h) |
| `REDIS_URL` | `redis://soc-redis:6379` | Redis connection URL |

## 24. MITRE ATT&CK Mapping (normalize.js)

### Direct Rule ID Mappings
| Rule ID | MITRE ID | Description |
|---------|----------|-------------|
| 5710 | T1110 | Multiple failed logins (syslog) |
| 5712 | T1110 | Brute force detected (syslog) |
| 6010 | T1110 | Multiple failed logons (Windows) |
| 5800 | T1068 | Exploit detected |
| 6005 | T1021 | Remote service creation |
| 5102 | T1046 | Network service scan |
| 5106 | T1046 | Port scan |

### Group-Based Fallback Mappings
| Rule Group | MITRE ID |
|------------|----------|
| `authentication_failed`, `authentication_failures` | T1110 (Brute Force) |
| `scan`, `recon` | T1046 (Network Service Scanning) |
| `policy_changed`, `privilege` | T1068 (Exploitation for Privilege Escalation) |

### Correlation-Engine Assigned MITRE
| Correlation Rule | MITRE ID | Kill Chain Stage |
|-----------------|----------|------------------|
| Lateral Movement | T1021 (Remote Services) | Lateral Movement |
| Account Compromise | T1078 (Valid Accounts) | Initial Access |
| Brute Force | T1110 (Brute Force) | Credential Access |
| Reconnaissance | T1046 (Network Service Scanning) | Reconnaissance |
| Firewall Drops | T1562 (Impair Defenses) | Defense Evasion |
| Cross-Source | unmapped | Multiple Stages |
| Host Cluster | unmapped | Multiple Stages |
| Entity Cluster | unmapped | Multiple Stages |
| Endpoint Activity | unmapped | Monitoring |

## 25. Deduplication Logic

Before correlation, alerts are deduplicated to prevent e.g. 791 identical "URL blocked" alerts from being treated as 791 separate items.

**Grouping key**: `{source_ip}|{rule_id}|{source_type}`
- Example: `192.168.5.132|100114|fortigate` groups all FortiGate URL blocks from that IP

**Output**: Each dedup group becomes one representative alert with:
- `_dedup_count`: Total number of original alerts in the group
- `_dedup_ids`: Array of all OpenSearch document IDs

These counts propagate into:
- `incident.alert_count` (sum of all `_dedup_count`)
- `incident.alert_ids` (flat array of all `_dedup_ids`)
- `incident.stats.top_rules[].count` (includes dedup counts)
- `incident.stats.severity_breakdown` (includes dedup counts)

## 26. Internal IP Detection

RFC 1918 private ranges:
- `10.0.0.0/8` (10.x.x.x)
- `172.16.0.0/12` (172.16.x.x — 172.31.x.x)
- `192.168.0.0/16` (192.168.x.x)

Used for:
- `alert._n.is_internal_source` — classification of source IP
- `entities.source_ips` — only internal IPs used as merge keys
- `entities.external_ips` — external cloud/CDN IPs tracked separately

## 27. Infrastructure IPs (Excluded from Clustering)

Exact exclusions:
- `192.168.120.2`, `192.168.120.1`, `192.168.18.53`, `192.168.21.5`
- `10.200.128.1`, `10.200.128.2`, `10.200.131.1`
- Pattern: Any IP ending in `.1`, `.2`, or `.254` within `192.168.*` or `10.*` subnets

These are gateways, routers, and infrastructure — they appear in many alerts but should never trigger clustering.

## 28. Incident ID Generation

Format: `INC-YYYYMMDD-{6-char hex}`

Hash input: `{title}-{first_seen_ISO}-{first_20_alert_ids_joined}`
Hash algorithm: MD5, first 6 hex chars, uppercase.

This ensures the same set of alerts always produces the same incident ID (idempotent upserts).

## 29. Incident Title Logic

Default titles per rule_type:
- `lateral_movement`: `Possible Lateral Movement from {srcip}`
- `account_compromise`: `Possible Account Compromise: {user} ({N} locations)`
- `brute_force`: `Brute Force from {srcip}`
- `recon`: `Reconnaissance from {srcip} ({N} targets)`
- `firewall_drops`: `Repeated Firewall Drops from {srcip} ({N} events)`
- `cross_source`: `Cross-source: {entity} ({SourceA} + {SourceB})`
- `host_cluster`: `Host activity: {hostname}`
- `endpoint_activity`: `Endpoint Activity: {agent} ({N} alerts)`
- `entity_cluster`: `Correlated activity: {primary_entity}`

**Smart title override**: If >80% of alerts share the same rule and it's not cross_source, the title becomes:
- Single source: `{SourceLabel}: {rule_description} — {primary_entity}`
- Multi source: `{rule_description} — {primary_entity}`

Where `primary_entity` = first source_user, or first source_ip, or first host.

## 30. Incident Merging Logic

On each correlation cycle, for each new incident:
1. Search `soc-incidents` for OPEN incidents where `first_seen` or `last_seen` is within a 4-hour window
2. For each candidate, check if any `entities.source_ips` or `entities.source_users` overlap
3. If match found:
   - Merge `alert_ids` (union)
   - Merge `entities` (union of all arrays)
   - Merge `sources` (union)
   - Extend `first_seen` / `last_seen` to cover both
   - Take **higher severity**
   - **Promote metadata** (title, rule_type, kill_chain, MITRE) if incoming rule has higher priority value
   - Merge `stats.top_rules` (combine counts, re-sort, take top 5)
   - Merge `stats.severity_breakdown` (sum counts)
4. If no match: create new incident

## 31. Server-Pure.js Proxy Details

### Auth Selection for Proxied Requests
- If target path includes `soc-incidents` → uses `OPENSEARCH_WRITER_AUTH` (soc-writer)
- Otherwise → uses `OPENSEARCH_AUTH` (soc-reader)

### Timestamp Sanitization
Before returning proxied responses, the server recursively scans for null/invalid `timestamp`, `first_seen`, `last_seen` fields and replaces them with `1970-01-01T00:00:00.000Z`. This prevents frontend date parsing crashes.

### Rate Limiting
- 120 requests per minute per client IP
- Window: 60 seconds (sliding)
- Returns 429 with `retry_after` seconds when exceeded
- Tracked in-memory (Map), resets on server restart

## 32. Known Network IPs & Agent Names

### Wazuh Agent Names
| Agent | Source Type | Notes |
|-------|------------|-------|
| `wazuh-manager` | fortigate/checkpoint | Receives syslog from firewalls |
| `dsi-dc01`, `dsi-dc02` | AD | Domain Controllers |
| `dsiexch1`, `dsiexch2` | Exchange | Exchange servers |
| `dsilexch1` | Exchange | Legacy Exchange |

### Known Internal Subnets
- `192.168.5.x` — User workstations
- `192.168.16.x` — Additional user subnet
- `192.168.18.x` — Infrastructure
- `192.168.21.x` — Infrastructure
- `192.168.120.x` — Infrastructure
- `192.168.200.x` — Firewall management (.25 = FortiGate, .100 = CheckPoint)
- `10.200.128.x` — Server network
- `10.200.131.x` — Server network (SOC server is .63)

### Firewall Management IPs
- `192.168.200.25` — FortiGate (detected via `location` field)
- `192.168.200.100` — CheckPoint (detected via `location` field)

## 33. Process Creation (Event 4688) Setup

For the audit policy `Process Creation` to capture command line arguments, a **registry key** must be set on each AD/Exchange server:

```
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit
  ProcessCreationIncludeCmdLine_Enabled = 1 (DWORD)
```

Or via group policy:
`Computer Configuration → Administrative Templates → System → Audit Process Creation → Include command line in process creation events → Enabled`

This is critical for detecting:
- Malicious process execution
- LOLBins (Living Off the Land)
- PowerShell/CMD abuse

## 34. File Structure Summary

```
daac-soc-ui/
├── dist/                          # Pre-built React frontend (served by server)
├── src/
│   ├── App.jsx                    # Routes: /, /incident/:id, /entity/:type/:value, /sources, /rules, /investigate
│   ├── App.css                    # All component styles (~1400 lines)
│   ├── main.jsx                   # React entry point
│   ├── styles/tokens.css          # CSS variables (colors, spacing, radii)
│   ├── components/
│   │   ├── incidents/
│   │   │   ├── IncidentCard.jsx   # Correlated incident card
│   │   │   ├── IncidentRow.jsx    # Non-correlated alert row
│   │   │   ├── IncidentRow.css
│   │   │   └── TimelineEvent.jsx  # Timeline event (grouped/single)
│   │   ├── layout/
│   │   │   ├── TopNav.jsx
│   │   │   ├── TopNav.css
│   │   │   ├── TimeRangePicker.jsx
│   │   │   └── TimeRangePicker.css
│   │   └── shared/
│   │       ├── EntityPill.jsx / .css
│   │       ├── SeverityBadge.jsx
│   │       ├── StatusPill.jsx / .css
│   ├── hooks/
│   │   └── useIncidentState.js   # Persist incident status to /api-state/
│   ├── utils/
│   │   ├── api.js                # HTTP functions (search, patchIncident, suppress, etc.)
│   │   ├── entities.js           # Entity extraction + noise filtering (frontend)
│   │   ├── queries.js            # All OpenSearch query builders
│   │   └── source.js             # detectSource() + SOURCE_LABELS (frontend copy)
│   └── views/
│       ├── Dashboard.jsx          # Main incident list
│       ├── IncidentDetail.jsx     # 3-panel detail view
│       ├── Investigate.jsx        # Advanced search
│       ├── EntityInvestigation.jsx # Entity deep-dive
│       ├── Sources.jsx            # Per-source views
│       └── Rules.jsx              # Rule fire counts
├── server-pure.js                 # HTTP server :8080 (static + API proxy)
├── correlation-engine.js          # Background worker (poll + correlate)
├── normalize.js                   # Alert normalization + MITRE mapping
├── noise-filter.js                # Noise IP/domain/user filtering
├── package.json                   # Dependencies
├── vite.config.js                 # Vite build config + dev proxy
├── index.html                     # HTML entry point
├── Dockerfile                     # Docker image definition
├── start.sh                       # Container startup (server + engine)
└── nginx.conf                     # Nginx config (for SSL termination)
```

---

## 35. How-To: Update normalize.js for New Alert Types

The `mapMitre()` function in `normalize.js` maps Wazuh rule IDs and groups to MITRE ATT&CK tactic IDs.
When new alert types start flowing, add entries to the `MAP` object and/or group-based fallbacks.

### Current mapMitre() function (normalize.js lines 85-109):
```javascript
function mapMitre(ruleId, groups) {
  const MAP = {
    "5710": "T1110",  // multiple failed logins (syslog)
    "5712": "T1110",  // brute force detected (syslog)
    "6010": "T1110",  // multiple failed logons (Windows)
    "5800": "T1068",  // exploit detected
    "6005": "T1021",  // remote service creation
    "5102": "T1046",  // network service scan
    "5106": "T1046",  // port scan
  };
  if (MAP[ruleId]) return MAP[ruleId];
  if (groups.includes("authentication_failed") || groups.includes("authentication_failures")) return "T1110";
  if (groups.includes("scan") || groups.includes("recon")) return "T1046";
  if (groups.includes("policy_changed") || groups.includes("privilege")) return "T1068";
  return null;
}
```

### Entries to Add for New Event IDs

Add these inside the `MAP` object:
```javascript
// Account lockout / brute force
"6020": "T1110",   // Windows account locked out (Event 4740)
// Account manipulation
"6030": "T1098",   // User account created (Event 4720)
"6031": "T1098",   // User account deleted (Event 4726)
"6032": "T1098",   // Password reset by admin (Event 4724)
// Privilege escalation
"6040": "T1098",   // Member added to global group (Event 4728)
"6041": "T1098",   // Member added to local group (Event 4732)
// Credential theft
"6050": "T1003",   // Directory Service access - DCSync (Event 4662)
// Defense evasion
"6060": "T1562",   // Audit policy changed (Event 4719)
// Execution
"6070": "T1059",   // Process created (Event 4688)
// Authentication
"6080": "T1558",   // Kerberos TGT issued (Event 4768)
"6081": "T1558",   // Kerberos TGS issued (Event 4769)
"6082": "T1557",   // NTLM authentication (Event 4776)
```

**Important**: The rule IDs above are PLACEHOLDERS. When Wazuh starts ingesting these events, check the actual Wazuh rule IDs in the alerts and use those. Run this query to find real IDs:
```
POST /api/wazuh-alerts-*/_search
{"size":0,"aggs":{"by_event":{"terms":{"field":"data.win.system.eventID"},"aggs":{"rule_ids":{"terms":{"field":"rule.id"}}}}}}
```

### New Group-Based Fallbacks to Add
```javascript
if (groups.includes("account_lockout")) return "T1110";
if (groups.includes("account_changed") || groups.includes("user_management")) return "T1098";
if (groups.includes("directory_service")) return "T1003";
if (groups.includes("process_creation")) return "T1059";
if (groups.includes("audit_policy")) return "T1562";
```

---

## 36. How-To: Add New Correlation Rules

New targeted rules go in `correlation-engine.js` inside the `runCorrelationRules()` function, in **Stage 1** (before cross-source).

### Where to Add
Look for the comment `// STAGE 1: TARGETED RULES` inside `runCorrelationRules()`. Add new rules AFTER the existing Firewall Drops rule but BEFORE the `// ── STAGE 2` comment.

### Template for a New Targeted Rule

Every targeted rule follows this pattern:
```javascript
// --- Rule: {Name} (priority {N}) ---
// Description: {what it detects}
for (const a of alerts) {
  if (consumed.has(a._id)) continue;
  // 1. Check if this alert matches the trigger condition
  const someField = a._source.data?.someField;
  if (!someField) continue;
  
  // 2. Find related alerts within time window
  const related = withinWindow(a, {minutes}, b => {
    // predicate: does alert b match the pattern?
    return b._source.data?.someField === someField && /* other conditions */;
  });
  
  // 3. If enough related alerts, create incident
  if (related.length >= {threshold}) {
    const all = [a, ...related];
    incidents.push(buildIncident(all, '{rule_type}', '{Title}', '{Kill Chain Stage}', '{MITRE_ID}'));
    all.forEach(x => consumed.add(x._id));
  }
}
```

### Rule: Account Lockout Storm (priority 65)
Detects 3+ account lockouts (Event 4740) for the same user within 5 minutes.
```javascript
// --- Rule: Account Lockout Storm (priority 65) ---
const lockoutUsers = new Map();
for (const a of alerts) {
  if (consumed.has(a._id)) continue;
  const eventId = a._n.event_id;
  if (eventId !== '4740' && eventId !== 4740) continue;
  const user = a._n.user;
  if (!user) continue;
  if (!lockoutUsers.has(user)) lockoutUsers.set(user, []);
  lockoutUsers.get(user).push(a);
}
for (const [user, lockouts] of lockoutUsers) {
  for (let i = 0; i < lockouts.length; i++) {
    const window = withinWindow(lockouts[i], 5, b => {
      return b._n.event_id == 4740 && b._n.user === user;
    });
    if (window.length >= 3) {
      const all = [lockouts[i], ...window];
      incidents.push(buildIncident(all, 'brute_force', `Account Lockout Storm: ${user} (${window.length} lockouts)`, 'Credential Access', 'T1110'));
      all.forEach(x => consumed.add(x._id));
      break; // one incident per user per cycle
    }
  }
}
```

### Rule: Privilege Escalation (priority 75)
Detects member added to sensitive groups (4728/4732) — Domain Admins, Administrators, etc.
```javascript
// --- Rule: Privilege Escalation (priority 75) ---
for (const a of alerts) {
  if (consumed.has(a._id)) continue;
  const eventId = a._n.event_id;
  if (eventId !== '4728' && eventId !== '4732' && eventId !== 4728 && eventId !== 4732) continue;
  const user = a._n.user;
  const targetGroup = a._source.data?.win?.eventdata?.TargetUserName || 'unknown group';
  // Only flag sensitive groups
  const sensitive = ['domain admins', 'administrators', 'enterprise admins', 'schema admins', 'account operators'];
  if (!sensitive.some(g => targetGroup.toLowerCase().includes(g))) continue;
  
  const related = withinWindow(a, 60, b => {
    return (b._n.event_id == 4728 || b._n.event_id == 4732) && b._n.user === user;
  });
  const all = [a, ...related];
  incidents.push(buildIncident(all, 'account_compromise', `Privilege Escalation: ${user} added to ${targetGroup}`, 'Persistence', 'T1098'));
  all.forEach(x => consumed.add(x._id));
}
```

### Rule: Audit Tampering / Defense Evasion (priority 85)
Detects audit policy changes (Event 4719) — someone disabling logging.
```javascript
// --- Rule: Audit Tampering (priority 85) ---
for (const a of alerts) {
  if (consumed.has(a._id)) continue;
  if (a._n.event_id != 4719) continue;
  const user = a._n.user;
  const host = a._n.host;
  incidents.push(buildIncident([a], 'endpoint_activity', `Audit Policy Changed by ${user} on ${host}`, 'Defense Evasion', 'T1562', 85));
  consumed.add(a._id);
}
```

### Rule: DCSync Detection (priority 90)
Detects suspicious Directory Service access (Event 4662) with specific GUIDs that indicate credential dumping.
```javascript
// --- Rule: DCSync Detection (priority 90) ---
const DCSYNC_GUIDS = ['1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'];
for (const a of alerts) {
  if (consumed.has(a._id)) continue;
  if (a._n.event_id != 4662) continue;
  const properties = (a._source.data?.win?.eventdata?.Properties || '').toLowerCase();
  if (!DCSYNC_GUIDS.some(guid => properties.includes(guid))) continue;
  const user = a._n.user;
  const host = a._n.host;
  // Exclude known DC machine accounts (they legitimately access DS)
  if (user && user.endsWith('$')) continue;
  incidents.push(buildIncident([a], 'lateral_movement', `Possible DCSync by ${user} from ${host}`, 'Credential Access', 'T1003', 90));
  consumed.add(a._id);
}
```

### Rule: Process Execution of Suspicious Commands (priority 55)
Detects process creation (Event 4688) with suspicious command lines.
```javascript
// --- Rule: Suspicious Process Execution (priority 55) ---
const SUSPICIOUS_PROCS = ['powershell', 'cmd.exe', 'psexec', 'wmic', 'mshta', 'certutil', 'bitsadmin'];
for (const a of alerts) {
  if (consumed.has(a._id)) continue;
  if (a._n.event_id != 4688) continue;
  const cmdLine = (a._source.data?.win?.eventdata?.CommandLine || '').toLowerCase();
  if (!cmdLine) continue;
  const matched = SUSPICIOUS_PROCS.find(p => cmdLine.includes(p));
  if (!matched) continue;
  const user = a._n.user;
  const host = a._n.host;
  incidents.push(buildIncident([a], 'endpoint_activity', `Suspicious Process: ${matched} by ${user} on ${host}`, 'Execution', 'T1059', 55));
  consumed.add(a._id);
}
```

### How Priority Works
The `buildIncident()` function accepts an optional `priority` parameter. When merging into an existing incident, if the new rule has a higher priority, it **promotes** the metadata (title, rule_type, kill_chain, MITRE). This means a DCSync detection (priority 90) would override a generic entity cluster (priority 20).

---

## 37. How-To: Build the Alert Simulator

The simulator is a standalone Node.js script that pushes realistic Wazuh alert documents to a local OpenSearch instance. Run it to populate the `wazuh-alerts-*` index with fake data for home development.

### File: `alert-simulator.js`

### Step 1: Setup

Create a new file `alert-simulator.js` in the project root. It only needs Node.js built-in `https` (or `http` for local dev with security disabled).

### Step 2: Core Push Function

```javascript
const http = require('http'); // Use http for local dev (security disabled)
const OPENSEARCH_HOST = process.env.OS_HOST || 'localhost';
const OPENSEARCH_PORT = process.env.OS_PORT || 9200;
const INDEX = 'wazuh-alerts-4.x-' + new Date().toISOString().slice(0,10).replace(/-/g, '.');

function pushAlert(doc) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(doc);
    const req = http.request({
      hostname: OPENSEARCH_HOST,
      port: OPENSEARCH_PORT,
      path: `/${INDEX}/_doc`,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }
    }, res => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => resolve(JSON.parse(data)));
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}
```

### Step 3: Alert Generator Functions

Each function generates a realistic alert document matching the exact Wazuh schema:

#### FortiGate Webfilter Block
```javascript
function genFortiGateBlock(srcip, user, url, ts) {
  return {
    timestamp: ts.toISOString(),
    '@timestamp': ts.toISOString(),
    rule: { id: '100114', level: 5, description: 'FortiGate: URL blocked — denied category in policy.', groups: ['firewall', 'web'] },
    agent: { name: 'wazuh-manager', id: '000' },
    location: '192.168.200.25',
    data: {
      subtype: 'webfilter', type: 'utm',
      srcip, dstip: randomExternalIP(),
      user, action: 'blocked',
      url, hostname: new URL(url).hostname,
      extra_data: 'FG200E3915800465'
    }
  };
}
```

#### CheckPoint Drop
```javascript
function genCheckPointDrop(srcip, dstip, ts) {
  return {
    timestamp: ts.toISOString(),
    '@timestamp': ts.toISOString(),
    rule: { id: '100116', level: 5, description: 'CheckPoint: Packet dropped by firewall rule.', groups: ['firewall'] },
    agent: { name: 'wazuh-manager', id: '000' },
    location: '192.168.200.100',
    data: { srcip, dstip, action: 'drop' }
  };
}
```

#### AD Successful Logon (Event 4624)
```javascript
function genADLogon(user, srcip, host, dc, ts) {
  return {
    timestamp: ts.toISOString(),
    '@timestamp': ts.toISOString(),
    rule: { id: '60106', level: 5, description: 'Windows: Successful logon.', groups: ['windows', 'authentication_success', 'security'] },
    agent: { name: dc, id: '010' },
    location: '/var/log/secure',
    data: {
      win: {
        system: { computer: `${dc}.dsi.daacdigital.com`, eventID: '4624', eventName: 'An account was successfully logged on' },
        eventdata: {
          TargetUserName: user, SubjectUserName: user,
          IpAddress: srcip, WorkstationName: host,
          LogonType: '3' // Network logon
        }
      }
    }
  };
}
```

#### AD Failed Logon (Event 4625)
```javascript
function genADFailedLogon(user, srcip, dc, ts) {
  return {
    timestamp: ts.toISOString(),
    '@timestamp': ts.toISOString(),
    rule: { id: '60106', level: 5, description: 'Windows: Failed logon attempt.', groups: ['windows', 'authentication_failed', 'security'] },
    agent: { name: dc, id: '010' },
    data: {
      win: {
        system: { computer: `${dc}.dsi.daacdigital.com`, eventID: '4625', eventName: 'An account failed to log on' },
        eventdata: {
          TargetUserName: user, SubjectUserName: '-',
          IpAddress: srcip, WorkstationName: '',
          LogonType: '3', Status: '0xc000006d', SubStatus: '0xc000006a'
        }
      }
    }
  };
}
```

#### AD Account Lockout (Event 4740)
```javascript
function genADLockout(user, srcip, dc, ts) {
  return {
    timestamp: ts.toISOString(), '@timestamp': ts.toISOString(),
    rule: { id: '6020', level: 7, description: 'Windows: Account locked out.', groups: ['windows', 'security', 'account_lockout'] },
    agent: { name: dc, id: '010' },
    data: { win: { system: { computer: `${dc}.dsi.daacdigital.com`, eventID: '4740', eventName: 'A user account was locked out' }, eventdata: { TargetUserName: user, SubjectUserName: '-', TargetDomainName: 'DSI' } } }
  };
}
```

#### AD Privilege Escalation (Event 4728/4732)
```javascript
function genPrivEsc(user, groupName, eventId, dc, ts) {
  return {
    timestamp: ts.toISOString(), '@timestamp': ts.toISOString(),
    rule: { id: eventId === '4728' ? '6040' : '6041', level: 8, description: `Windows: Member added to ${eventId === '4728' ? 'global' : 'local'} security group.`, groups: ['windows', 'security'] },
    agent: { name: dc, id: '010' },
    data: { win: { system: { computer: `${dc}.dsi.daacdigital.com`, eventID: eventId, eventName: 'A member was added to a security-enabled group' }, eventdata: { MemberName: user, TargetUserName: groupName, SubjectUserName: 'admin-user' } } }
  };
}
```

#### AD Audit Policy Change (Event 4719)
```javascript
function genAuditChange(user, host, dc, ts) {
  return {
    timestamp: ts.toISOString(), '@timestamp': ts.toISOString(),
    rule: { id: '6060', level: 10, description: 'Windows: System audit policy was changed.', groups: ['windows', 'security', 'audit_policy'] },
    agent: { name: dc, id: '010' },
    data: { win: { system: { computer: `${dc}.dsi.daacdigital.com`, eventID: '4719', eventName: 'System audit policy was changed' }, eventdata: { SubjectUserName: user, CategoryId: '%%8273', SubcategoryGuid: '{0CCE9215-69AE-11D9-BED3-505054503030}' } } }
  };
}
```

#### AD DCSync (Event 4662)
```javascript
function genDCSync(user, host, dc, ts) {
  return {
    timestamp: ts.toISOString(), '@timestamp': ts.toISOString(),
    rule: { id: '6050', level: 13, description: 'Windows: Suspicious directory service access detected.', groups: ['windows', 'security', 'directory_service'] },
    agent: { name: dc, id: '010' },
    data: { win: { system: { computer: `${dc}.dsi.daacdigital.com`, eventID: '4662', eventName: 'An operation was performed on an object' }, eventdata: { SubjectUserName: user, WorkstationName: host, Properties: '%%7688\n\t\t%%7685\n\t\t\t{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}' } } }
  };
}
```

#### AD Process Creation (Event 4688)
```javascript
function genProcessCreate(user, host, commandLine, dc, ts) {
  return {
    timestamp: ts.toISOString(), '@timestamp': ts.toISOString(),
    rule: { id: '6070', level: 5, description: 'Windows: A new process has been created.', groups: ['windows', 'security', 'process_creation'] },
    agent: { name: dc, id: '010' },
    data: { win: { system: { computer: `${dc}.dsi.daacdigital.com`, eventID: '4688', eventName: 'A new process has been created' }, eventdata: { SubjectUserName: user, NewProcessName: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', CommandLine: commandLine, ParentProcessName: 'C:\\Windows\\System32\\cmd.exe' } } }
  };
}
```

#### Exchange Service Change (Event 7040)
```javascript
function genExchangeEvent(agent, serviceName, ts) {
  return {
    timestamp: ts.toISOString(), '@timestamp': ts.toISOString(),
    rule: { id: '61104', level: 3, description: 'Service startup type was changed', groups: ['windows'] },
    agent: { name: agent, id: '011' },
    location: 'EventChannel',
    data: { win: { system: { computer: `${agent}.dsi.daacdigital.com`, eventID: '7040' }, eventdata: { param1: serviceName, param2: 'automatic', param3: 'disabled' } } }
  };
}
```

#### AD Logoff (Event 4634)
```javascript
function genADLogoff(user, dc, ts) {
  return {
    timestamp: ts.toISOString(), '@timestamp': ts.toISOString(),
    rule: { id: '60106', level: 3, description: 'Windows: Account logoff.', groups: ['windows', 'security'] },
    agent: { name: dc, id: '010' },
    data: { win: { system: { computer: `${dc}.dsi.daacdigital.com`, eventID: '4634', eventName: 'An account was logged off' }, eventdata: { TargetUserName: user, LogonType: '3' } } }
  };
}
```

### Step 4: Scenario Definitions

Create scenarios that generate realistic multi-alert patterns:

```javascript
async function runScenario(scenario) {
  const now = new Date();
  const alerts = [];
  
  switch (scenario) {
    case 'brute-force':
      // 8 failed logons from same IP within 5 minutes, then lockout
      for (let i = 0; i < 8; i++) {
        alerts.push(genADFailedLogon('CRISTIAN.MAZUR', '10.99.1.50', 'dsi-dc01', new Date(now - (8-i)*30000)));
      }
      alerts.push(genADLockout('CRISTIAN.MAZUR', '10.99.1.50', 'dsi-dc01', now));
      break;

    case 'lateral-movement':
      // FW block from IP, then auth success from same IP within 10 min
      alerts.push(genCheckPointDrop('192.168.5.50', '10.200.128.5', new Date(now - 600000)));
      alerts.push(genADLogon('ADMIN.USER', '192.168.5.50', 'WORKSTATION-X', 'dsi-dc01', now));
      break;

    case 'account-compromise':
      // Same user from 3 different IPs within same hour
      alerts.push(genADLogon('TATIANA.DIMITROVA', '192.168.5.107', 'DESKTOP-A', 'dsi-dc01', new Date(now - 3600000)));
      alerts.push(genADLogon('TATIANA.DIMITROVA', '192.168.5.200', 'DESKTOP-B', 'dsi-dc01', new Date(now - 1800000)));
      alerts.push(genADLogon('TATIANA.DIMITROVA', '192.168.16.50', 'LAPTOP-C', 'dsi-dc02', now));
      break;

    case 'cross-source':
      // Same IP in both FortiGate and CheckPoint
      alerts.push(genFortiGateBlock('192.168.5.132', 'TATIANA.DIMITROVA', 'https://suspicious-site.com', new Date(now - 60000)));
      alerts.push(genCheckPointDrop('192.168.5.132', '52.0.252.191', now));
      break;

    case 'privilege-escalation':
      // User added to Domain Admins
      alerts.push(genPrivEsc('SUSPICIOUS.USER', 'Domain Admins', '4728', 'dsi-dc01', now));
      break;

    case 'dcsync':
      // DCSync attempt
      alerts.push(genDCSync('attacker-user', '192.168.5.99', 'dsi-dc01', now));
      break;

    case 'audit-tampering':
      // Someone changed audit policy
      alerts.push(genAuditChange('rogue-admin', 'DESKTOP-XYZ', 'dsi-dc01', now));
      break;

    case 'suspicious-process':
      // PowerShell with encoded command
      alerts.push(genProcessCreate('USER.NAME', 'WORKSTATION-1', 'powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA', 'dsi-dc01', now));
      break;

    case 'recon':
      // Same IP scanning 5 different destinations
      for (let i = 0; i < 5; i++) {
        alerts.push(genCheckPointDrop('192.168.5.77', `10.200.128.${10+i}`, new Date(now - (5-i)*60000)));
      }
      break;

    case 'firewall-drops':
      // 10 drops from same source
      for (let i = 0; i < 10; i++) {
        alerts.push(genCheckPointDrop('192.168.5.88', randomExternalIP(), new Date(now - (10-i)*30000)));
      }
      break;

    case 'exchange-activity':
      // Exchange service changes
      alerts.push(genExchangeEvent('dsiexch1', 'MSExchangeIS', new Date(now - 60000)));
      alerts.push(genExchangeEvent('dsiexch1', 'MSExchangeTransport', now));
      break;

    case 'mixed-day':
      // Normal day with mixed alerts from all sources
      alerts.push(...generateMixedDay());
      break;
  }
  
  for (const alert of alerts) {
    await pushAlert(alert);
    await new Promise(r => setTimeout(r, 50)); // small delay to avoid overwhelming
  }
  console.log(`Pushed ${alerts.length} alerts for scenario: ${scenario}`);
}
```

### Step 5: CLI Runner

```javascript
// Usage: node alert-simulator.js <scenario> [scenario2] ...
// Examples:
//   node alert-simulator.js brute-force
//   node alert-simulator.js lateral-movement cross-source
//   node alert-simulator.js mixed-day
//   node alert-simulator.js brute-force lateral-movement account-compromise privilege-escalation

const scenarios = process.argv.slice(2);
if (scenarios.length === 0) {
  console.log('Available scenarios: brute-force, lateral-movement, account-compromise, cross-source, privilege-escalation, dcsync, audit-tampering, suspicious-process, recon, firewall-drops, exchange-activity, mixed-day');
  process.exit(1);
}

(async () => {
  for (const s of scenarios) {
    await runScenario(s);
  }
})();
```

### Step 6: Running at Home

```bash
# 1. Start OpenSearch + Redis
docker compose up -d

# 2. Push a brute force scenario
node alert-simulator.js brute-force

# 3. Push a mixed day (all sources)
node alert-simulator.js mixed-day

# 4. Start correlation engine (will process the alerts)
node correlation-engine.js

# 5. Start the server
node server-pure.js

# 6. Open http://localhost:8080 and check incidents
```

### Important: Environment Variables for Local Dev

When running locally, set these environment variables:
```bash
# For correlation-engine.js
export OPENSEARCH_HOST=localhost
export REDIS_URL=redis://localhost:6379
export STATE_FILE=./engine_state.json   # local file instead of /var/soc/

# For server-pure.js
# No special envs needed if OpenSearch is on localhost:9200
# But may need to update the hardcoded auth if security is disabled

# For alert-simulator.js
export OS_HOST=localhost
export OS_PORT=9200
```

### OpenSearch Security Note
If your local OpenSearch has `plugins.security.disabled=true`, use `http` instead of `https` in all code:
- In `correlation-engine.js`: change `https.request` to `http.request` (or set `OPENSEARCH_PROTOCOL=http`)
- In `server-pure.js`: same change
- In `alert-simulator.js`: already uses `http`

The cleanest approach is to add a protocol env var:
```javascript
const proto = process.env.OPENSEARCH_PROTOCOL === 'http' ? require('http') : require('https');
```

---

## 38. Step-by-Step Home Dev Workflow

### Phase 1: Environment Setup (one-time)
1. Install Node.js 20+ on your home machine
2. Install Docker Desktop
3. Clone/copy the `daac-soc-ui` folder from work
4. Run `npm install` in the `daac-soc-ui` folder (this gets Linux-compatible node_modules)
5. Create `docker-compose.yml` with OpenSearch + Redis
6. `docker compose up -d` to start services
7. Verify: `curl http://localhost:9200` should return OpenSearch info

### Phase 2: Build the Simulator
1. Create `alert-simulator.js` using the patterns in Section 37
2. Run `node alert-simulator.js mixed-day` to populate alerts
3. Verify: `curl http://localhost:9200/wazuh-alerts-*/_count` should show alert count

### Phase 3: Update Code for New Events
1. Edit `normalize.js` — add MITRE mappings (Section 35)
2. Edit `correlation-engine.js` — add new targeted rules (Section 36)
3. Set env vars: `OPENSEARCH_HOST=localhost`, `REDIS_URL=redis://localhost:6379`, `STATE_FILE=./engine_state.json`
4. Run `node correlation-engine.js` and watch it process alerts and create incidents
5. Run `node server-pure.js` and open `http://localhost:8080`

### Phase 4: Develop & Test
1. Run `npm run dev` for hot-reload frontend development
2. Use the Investigate page to run raw OpenSearch queries and verify alert documents
3. Check the Dashboard for new incident types (brute force, lateral movement, etc.)
4. Click into incidents to verify timeline, entities, correlation evidence
5. Test the suppression workflow

### Phase 5: Build & Deploy to Production
1. Run `npm run build` to produce `dist/`
2. Upload `dist/` + updated backend files to server via pscp
3. Run docker compose build + up on server
4. Verify at https://10.200.131.63:8080

### Phase 6: When Real Logs Start Flowing
1. Check actual Wazuh rule IDs: query `wazuh-alerts-*` for new event IDs
2. Update MITRE mappings with REAL rule IDs (replace placeholders)
3. Update `detectSource()` if new agent names appear
4. Update `SOURCE_FILTERS` in queries.js for new source patterns
5. Update `normalizeEntities()` if new entity fields appear
6. Test with real data, adjust thresholds as needed

### Quick Reference: Files to Edit for Each Change

| Change | File | What to Edit |
|--------|------|-------------|
| Add MITRE mapping | `normalize.js` | `mapMitre()` → `MAP` object |
| Add correlation rule | `correlation-engine.js` | `runCorrelationRules()` → Stage 1 |
| Add source detection | `correlation-engine.js` | `detectSource()` function |
| Add frontend source filter | `src/utils/queries.js` | `SOURCE_FILTERS` object |
| Add frontend source label | `src/utils/source.js` | `SOURCE_LABELS` + `detectSource()` |
| Add entity extraction field | `src/utils/entities.js` | `ENTITY_FIELDS` + `extractEntities()` |
| Add noise filter | `noise-filter.js` | `IGNORED_DOMAINS` / `IGNORED_IP_EXACT` / `isNoiseUser()` |
| Add infra IP exclusion | `correlation-engine.js` | `INFRA_IPS` set + `isInfraIP()` |
| Add new view/page | `src/App.jsx` | Add `<Route>` + import |
| Add CSS styles | `src/App.css` | Add class definitions |
| Update API proxy | `vite.config.js` | Change proxy target |
| Update server config | `server-pure.js` | Change constants at top of file |
