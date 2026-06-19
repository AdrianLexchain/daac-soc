# DAAC SOC UI — Known Issues & Bug Tracker

> Created: 2026-05-29
> Context: React dashboard for Wazuh SOC platform with OpenSearch backend
> Server: Air-gapped, 102 shards, node:20-alpine Docker deployment

---

## 1. CRITICAL: Nested Object Access Bug (Systemic)

**Status:** Mostly fixed, may have remaining instances

**Problem:** The codebase systematically uses bracket notation with dot-separated strings to access nested OpenSearch `_source` fields:
```js
// BROKEN — looks for literal key "data.srcip", returns undefined
doc._source['data.srcip']

// CORRECT — traverses nested objects
doc._source.data?.srcip
```

**Impact:** Fields show as `undefined`, `—`, or blank across the entire UI.

**Files already fixed:**
- `Dashboard.jsx` — IP counting for Top Source IPs chart
- `IncidentRow.jsx` — severity, title, source, time, entities
- `IncidentDetail.jsx` — header, rule detail, entity extraction, timeline
- `TimelineEvent.jsx` — time, rule, severity, description
- `EntityInvestigation.jsx` — table columns, severity counts
- `Sources.jsx` — events table
- `Rules.jsx` — rule description from top_hits
- `queries.js` — timeline query entity values

**Potential remaining issues:** Search for any remaining `['data.`, `['rule.`, `['agent.` patterns.

---

## 2. Source Detection Shows "Wazuh" Everywhere

**Status:** Partially fixed, still showing wrong values

**Problem:** The `agent.name` field in Wazuh alerts is always the collector (e.g., `wazuh.manager`), NOT the actual log source. The dashboard shows:
- Source column: `wazuh.manager` (IncidentRow) or `Wazuh` (detectSource)
- Entities: `wazuh.manager` as a host entity

**What FortiSIEM does:** FortiSIEM parses the actual log source from event content — it shows `FortiGate`, `Checkpoint`, `AD`, `Exchange` based on the original device that generated the log, not the collector.

**Current detectSource logic (`src/utils/source.js`):**
```js
// Checks data.devicevendor, location, rule.groups
// But location for Wazuh-collected FortiGate logs may not contain "fortigate"
// Need to inspect actual location values in OpenSearch
```

**Files affected:**
- `IncidentRow.jsx` — source column
- `IncidentDetail.jsx` — meta line shows "Source: Wazuh"
- `TimelineEvent.jsx` — source badge
- `extractEntities()` — adds `agent.name` as host entity (wrong)

**Required fix:**
1. Inspect actual `location` values in OpenSearch for FortiGate/Checkpoint/AD/Exchange events
2. Update `detectSource()` to handle Wazuh's `location` format correctly
3. Remove `agent.name` from entities, or replace with actual source hostname
4. Potentially parse `data` fields like `data.hostname`, `data.device`, `data.srctype`

---

## 3. Event Timeline Empty on Incident Detail

**Status:** Fixed in query, may still be empty due to narrow time window

**Problem:** Timeline was empty because `incidentTimelineQuery` sent `undefined` values in `should` clauses.

**Fix applied:** Filter out undefined `should` clauses, fallback to time-window-only if no correlation fields.

**Remaining concern:** ±5 minute window (`ts - 5min` to `ts + 5min`) may be too narrow. If an alert fires at 12:54:30 and there are no other events sharing the same IP/agent in that exact 10-minute window, timeline stays empty.

**Potential improvements:**
- Widen window to ±15 or ±30 minutes
- Or show ALL events from same source in last hour, not just nearby-time
- Or show "No correlated events found" message instead of blank panel

---

## 4. Top Source IPs Chart Data Limitation

**Status:** Worked around, not truly fixed

**Problem:** OpenSearch `terms` aggregation on `data.srcip` crashes with `array_index_out_of_bounds_exception` across 102 shards.

**Current workaround:** Derive top IPs client-side from the 50 incident feed documents.

**Limitation:** Only shows IPs from the most recent 50 alerts, not a true top-10 across all alerts in the time range.

**Potential real fixes:**
- Try `terms` on `agent.ip` with `execution_hint: 'global_ordinals'`
- Use `composite` aggregation with `after` pagination
- Query a single recent index instead of wildcard `wazuh-alerts-*`
- Reindex with fewer shards

---

## 5. Entity Investigation Shows `wazuh.manager` as Host

**Status:** Broken

**Problem:** `extractEntities()` in `IncidentRow.jsx` and `IncidentDetail.jsx` adds `agent.name` (the collector) as a "host" entity. Users see `wazuh.manager` as an entity they can investigate, which is useless.

**Required fix:**
```js
// Remove or replace this:
if (s.agent?.name) entities.push({ type: 'host', value: s.agent.name })

// Replace with actual source hostname from event data:
if (s.data?.hostname) entities.push({ type: 'host', value: s.data.hostname })
if (s.data?.device) entities.push({ type: 'host', value: s.data.device })
```

---

## 6. CORS Preflight on OpenSearch Proxy

**Status:** Fixed

**Problem:** Browser sends `OPTIONS` before every `POST`, server forwarded to OpenSearch which didn't respond with CORS headers.

**Fix:** Added `OPTIONS` handler in `server-pure.js` that returns `204` with CORS headers before proxying.

---

## 7. Wildcard Index Document Retrieval Fails

**Status:** Fixed

**Problem:** `GET /wazuh-alerts-*/_doc/<id>` doesn't support wildcards. Returns 404.

**Fix:** Changed to `POST /_search` with `_id` term query.

---

## 8. Missing CSS for Multiple Views

**Status:** Fixed for Dashboard and IncidentDetail, may need more for other views

**Problem:** `App.css` only had generic styles. Each view had unstyled components.

**Fixes applied:**
- Dashboard: summary badges, charts grid, incident table, toolbar
- IncidentDetail: breadcrumb, header, 3-column grid, timeline, raw JSON

**May still need:** EntityInvestigation, Sources, Rules, Investigate view-specific CSS.

---

## 9. Deployment Artifacts Get Nested

**Status:** Process workaround in place

**Problem:** `pscp -r dist/` creates `dist/dist/` on remote if old `dist` exists.

**Workaround:** `rm -rf /home/wazuhadmin/daac-soc-ui/dist` before each `pscp`.

---

## Action Items for Next Developer

1. **Inspect actual OpenSearch data** to fix source detection:
   ```bash
   docker exec single-node-wazuh.indexer-1 curl -sk -u admin:SecretPassword \
     -X POST 'https://localhost:9200/wazuh-alerts-*/_search' \
     -H 'Content-Type: application/json' \
     -d '{"size":5,"_source":["location","agent.name","data.devicevendor","data.srctype","data.hostname"],"query":{"match_all":{}}}'
   ```
   Look at `location` values for FortiGate, Checkpoint, AD, Exchange events.

2. **Update `detectSource()`** in `src/utils/source.js` based on real `location` patterns.

3. **Fix `extractEntities()`** to not add `agent.name` as host; use actual source host from event data.

4. **Widen timeline window** or change correlation strategy in `incidentTimelineQuery`.

5. **Add "no correlated events" empty state** to timeline panel.

6. **Audit all files** for remaining `['field.nested']` bracket notation bugs.
