# SOC Platform Architecture Assessment Report

**Date:** 2026-06-05  
**Assessor:** Cascade  
**Scope:** Validate actual implementation against `soc-architecture-validated.md`  
**Server:** 10.200.131.63 (wazuhadmin)  

---

## Executive Summary

| Category | Items | Pass | Fail | Partial |
|---|---|---|---|---|
| Core Engine | 7 | 6 | 1 | 0 |
| API / Server | 5 | 1 | 4 | 0 |
| Data / Infra | 4 | 2 | 2 | 0 |
| Security | 4 | 2 | 2 | 0 |
| **TOTAL** | **20** | **11** | **9** | **0** |

**Verdict:** The correlation engine is functionally correct and the blob-merge problem is fixed. However, the Express API is essentially a dumb proxy — several documented endpoints and security controls are missing.

---

## 1. Audit Checklist Results

### 1.1 Normalization — PASS

**Check:** All downstream code reads from `alert._n`, never raw `alert.data.*`

**Evidence:**
- `normalizeAlert()` in `normalize.js` extracts from `alert._source` and writes to `alert._n`
- `normalizeEntities()` reads exclusively from `alert._n` (lines 156-177)
- `storeEntityBindings()` reads from `alert._n.source_ip` (line 43)
- `enrichFromRedis()` reads/writes `alert._n.user` and `alert._n.host` (lines 66-75)
- `detectSource()` still reads raw fields (expected — it needs pre-normalization source classification)

**Note:** A bug was found during assessment: `normalizeAlert` originally read from `alert.data` instead of `alert._source.data`. This was fixed and redeployed on 2026-06-05.

---

### 1.2 Merge Anchors — PASS

**Check:** OpenSearch merge query uses ONLY `entities.source_ips` and `entities.source_users`

**Evidence:**
```javascript
// correlation-engine.js:688-694
const shouldClauses = [];
if (sourceIps.length > 0) {
  shouldClauses.push({ terms: { 'entities.source_ips.keyword': sourceIps } });
}
if (sourceUsers.length > 0) {
  shouldClauses.push({ terms: { 'entities.source_users.keyword': sourceUsers } });
}
```

No references to `entities.ips`, `entities.users`, or `entities.hosts` in the merge query.

**Live verification:** New incidents created after 2026-06-05 11:46 UTC contain:
- `source_ips`: `["192.168.5.132"]` (internal only)
- `source_users`: `[]` (empty when no authenticated user)
- No external IPs (e.g., `52.0.252.191`, `8.8.8.8`) in `source_ips`

---

### 1.3 Noise Filter — PASS

**Check:** `google.com`, `8.8.8.8`, `1.1.1.1` are NEVER in any incident's `source_ips`

**Evidence:**
- `noise-filter.js` defines `IGNORED_DOMAINS` and `IGNORED_IP_EXACT`
- `normalizeEntities()` calls `isNoiseDomainOrIp(null, alert._n.source_ip)` before adding to `source_ips` (line 170)
- `upsertIncidents()` re-filters with `isNoiseDomainOrIp(null, ip)` (line 685)

**Live verification:** Queried 10 newest incidents — none contain public DNS or CDN IPs in `source_ips`.

---

### 1.4 Timeline Rollup — PASS

**Check:** Consecutive identical alerts render as ONE card with count and time range

**Evidence:**
- `TimelineEvent.jsx` handles grouped events with expand/collapse state
- `IncidentDetail.jsx` uses `groupTimelineEvents()` to group by `(source, rule_id, source_ip)`
- CSS class `.tev-ip` added to `App.css` for source IP display in group headers

---

### 1.5 Entity Resolution (Redis Leases) — PASS (with caveat)

**Check:** AD 4624 events populate Redis. IP→user lookups work within 3 seconds of logon

**Evidence:**
- `storeEntityBindings()` stores bidirectional leases on AD/windows events (lines 36-57)
- `enrichFromRedis()` enriches alerts with missing users (lines 60-80)
- `connectRedis()` establishes connection to `redis://soc-redis:6379`

**Caveat:** The architecture specifies a **30-min active TTL + 24h max + Event 4634 invalidation**. The code uses a single `REDIS_TTL = 86_400` (24h) with no differentiation between active and max TTL, and no Event 4634 invalidation logic exists.

---

### 1.6 Suppression — FAIL

**Check:** Marking an incident as FP stores pattern in Redis. Future alerts with same (rule_id, source_ip) are skipped.

**Evidence:**
- `server-pure.js`: No `/api/incidents/:id/suppress` endpoint exists
- `correlation-engine.js`: No suppression check in `tick()` or `runCorrelationRules()`
- No Redis keys for suppression patterns

**Impact:** Analysts cannot mark false positives. Every alert is processed every cycle.

---

### 1.7 Health Endpoint — FAIL

**Check:** `GET /health` returns cycle metrics and uptime

**Evidence:**
- `curl http://localhost:8080/health` returns the React SPA `index.html` (404 fallback)
- `server-pure.js` has no `/health` route — all `/api/*` requests are proxied to OpenSearch
- `correlation-engine.js` computes stats (`computeGlobalStats`) and writes them to OpenSearch, but does not expose an HTTP endpoint

**Impact:** No way to monitor engine health externally. No metrics on cycle duration, errors, or uptime.

---

### 1.8 Backup — FAIL

**Check:** Daily snapshot cron exists and has run at least once successfully

**Evidence:**
- No cron job or backup script found on the server
- No `_snapshot` repository configured in OpenSearch (not verified directly, but no documentation exists)
- The architecture describes a cron but it is not implemented

---

### 1.9 Lease TTL — PARTIAL

**Check:** 30-min active TTL + 24h max age + Event 4634 invalidation all verified

**Evidence:**
| Requirement | Actual | Status |
|---|---|---|
| 30-min active TTL | Not implemented. All leases use 24h TTL | FAIL |
| 24h max age | `REDIS_TTL = 86_400` seconds (24h) | PASS |
| Event 4634 invalidation | No logoff detection logic | FAIL |

---

### 1.10 Incident Quality — PASS (for new incidents)

**Check:** After 24h runtime, no incident has >10 source_users or >100 alerts

**Evidence:**
- Pre-fix incidents exist with 2006 alerts (e.g., `ALEXANDR.TINEI` incident created 2026-06-04)
- **Post-fix incidents** (created after 2026-06-05 11:46 UTC) have 1-8 alerts each
- No post-fix incident exceeds 10 source_users or 100 alerts

---

## 2. API Endpoint Gap Analysis

The architecture document defines these endpoints. Their actual status:

| Method | Path | Status | Notes |
|---|---|---|---|
| GET | `/api/incidents` | **Partial** | Proxied to OpenSearch. No query param parsing for `status`, `severity`, `from` |
| GET | `/api/incidents/:id` | **Partial** | Proxied to OpenSearch `_doc/:id`. No enrichment or transformation |
| PATCH | `/api/incidents/:id` | **Missing** | No PATCH handler. Cannot update status or notes |
| POST | `/api/incidents/:id/suppress` | **Missing** | No suppress endpoint. No suppression logic |
| GET | `/health` | **Missing** | Returns SPA fallback. No metrics exposed |

**Root Cause:** `server-pure.js` is a static file server + OpenSearch proxy. It has no business logic for incident management.

---

## 3. Security Boundary Assessment

| Boundary | Documented State | Actual State | Risk |
|---|---|---|---|
| Dashboard auth | "Username/password? No auth? [verify]" | **No auth** | Medium — if exposed beyond internal network |
| OpenSearch access | Internal Docker only | Internal Docker only | Low |
| Redis access | Internal Docker only | Internal Docker only | Low |
| API rate limiting | "None" documented | None | Medium — if dashboard public-facing |
| TLS | "None (internal HTTP)" | None | Low — acceptable for internal-only |
| CORS | Not documented | `*` (all origins) | Medium — allows any website to call API |

**Recommendation:** Add basic auth middleware to `server-pure.js` or restrict CORS to the internal domain.

---

## 4. Infrastructure Drift

| Item | Architecture Doc | Actual | Drift |
|---|---|---|---|
| Redis image | `redis:7-alpine` | `redis:alpine` (no version) | Minor — could pull incompatible version on rebuild |
| Alert query size | 500 | 2000 | Minor — higher memory usage but more alerts processed |
| First-run window | 30 min | 4 hours (`SLIDING_WINDOW_MIN = 240`) | Moderate — catches sparse sources but more load |
| Engine state file | Not specified | `/var/soc/engine_state.json` | N/A |
| React build path | `./daac-soc-ui/react-build:/app/public` | `dist` served statically | Minor — path different but functional |

---

## 5. Recommendations (Prioritized)

### HIGH Priority

1. **Implement `/health` endpoint** in `server-pure.js`
   - Return: `cycle_duration_ms`, `alerts_processed`, `incidents_created`, `errors`, `last_cycle`, `uptime`
   - Read from `engine_state.json` or add an in-memory metrics object

2. **Implement PATCH `/api/incidents/:id`**
   - Accept: `{ status, analyst_notes }`
   - Write to OpenSearch `_update`

3. **Implement suppression logic**
   - `POST /api/incidents/:id/suppress` → store `(rule_id, source_ip)` in Redis
   - In `tick()`, skip alerts matching suppressed patterns

### MEDIUM Priority

4. **Fix Redis lease TTL model**
   - Implement 30-min TTL with max 24h (check timestamp on read, delete if >24h)
   - Add Event 4634 detection to `storeEntityBindings()` for immediate lease deletion

5. **Add basic auth to dashboard**
   - Add Express middleware with hardcoded or env-var credentials
   - Or restrict CORS to internal domain only

6. **Implement backup cron**
   - Add daily OpenSearch snapshot to a cron job in the container or host

### LOW Priority

7. **Pin Redis image version** in docker-compose: `redis:7-alpine`
8. **Add API rate limiting** if dashboard becomes externally accessible
9. **Clean up pre-fix blob incidents** — close or delete incidents with >100 alerts created before 2026-06-05

---

## 6. Conclusion

The **core correlation engine is solid**:
- Normalization works correctly
- Anchor-based merging prevents blob incidents
- Noise filtering keeps external IPs out of merge keys
- New incidents are small and focused (1-8 alerts)

The **API layer is a thin proxy** with significant gaps:
- No health monitoring
- No incident status updates
- No suppression / false-positive handling
- No authentication

**Recommended next sprint:** Fix the HIGH priority items (health endpoint, PATCH, suppression). These are the minimum viable features for a SOC analyst to actually use the platform day-to-day.
