# DAAC SOC Platform — AI Handoff & Context Document
> **Purpose:** This document is written FOR an AI assistant. Paste it at the start of a new session so the AI immediately understands the project, the current state, and what needs to be done next.
> **Last updated:** June 2026 (home dev machine session)
> **Author:** Adrian

---

## 🧠 INSTRUCTIONS FOR THE AI READING THIS

You are being brought into an ongoing SOC (Security Operations Center) platform development project. The developer (Adrian) has switched machines. Your job is to **self-assess the codebase** and determine exactly where things stand — do not ask Adrian what is done or not done, figure it out yourself by reading the files.

**Do this immediately, in order:**

1. **Read this entire document** to understand the architecture, stack, and task list
2. **Scan the project directory** — read the actual files on disk to assess real completion state:
   - Check if `docker-compose.yml` exists and contains DSIEM + Logstash + Filebeat services
   - Check if a Filebeat config exists and is set up to ship DSIEM alarm logs → Logstash
   - Check if Logstash pipeline configs exist (wazuh-alerts normalization pipeline + alarm receiving pipeline)
   - Check if DSIEM directives exist in the correct format (`plugin_id`, `plugin_sid`, `stages`)
   - Check `pro-engine` source to confirm it POSTs normalized events to the DSIEM HTTP endpoint
   - Check `server-pure.js` to see if `/health` proxies `pro-engine :8081`
   - Check `queries.js` / `api.js` for any `siem_alarms-*` references
   - Check `Dashboard.jsx`, `IncidentCard.jsx`, `IncidentDetail.jsx`, `EntityInvestigation.jsx` for DSIEM field rendering
3. **Update the task list** based on what you actually find in the code — override the statuses in this document with ground truth from the files
4. **Present Adrian with a brief status report:** what is truly done, what is half-done, what is untouched
5. **Identify the single next task** and start working on it without waiting to be asked
6. **Never introduce new npm dependencies** — the system is air-gapped in production
7. **Never redo or re-suggest things already fully implemented** in the codebase

---

## 1. Project Identity

| Property | Value |
|----------|-------|
| **Project name** | DAAC SOC Platform |
| **Home machine root** | `/home/ady/Desktop/adrian/adrian_soc_updated_corelation` |
| **Work machine root** | (confirm with Adrian on arrival) |
| **Architecture type** | Air-gapped SOC — no internet in production |
| **Core tech stack** | Node.js backend, React/Vite frontend, OpenSearch, Redis, DSIEM |
| **Local dev ports** | Dashboard `:8080`, pro-engine `:8081` |

---

## 2. Confirmed System Architecture

This is the **agreed and locked** architecture. Do not suggest alternatives.

```
Wazuh Agent → wazuh-alerts-* (OpenSearch)
                     ↓
        ┌─── pro-engine (:8081) ───┐
        │  reads wazuh-alerts-*    │
        │  enriches via Redis      │
        │    lease:{ip} → user     │
        │  UTC normalize           │
        │  writes → siem_events    │
        └────────────┬─────────────┘
                     ↓
             ┌── DSIEM Engine ──┐
             │  reads siem_events│
             │  applies directives│
             │  risk scoring     │
             │  writes → siem_alarms-*│
             └────────┬──────────┘
                      ↓
        ┌── Dashboard (existing) ──┐
        │  reads siem_alarms-*     │
        │  reads wazuh-alerts-*    │  ← for raw alert drill-down
        │  /health ← pro-engine    │
        │  server-pure.js :8080    │
        └──────────────────────────┘
```

### Full Pipeline (Docker)
```
Wazuh Manager
    ↓
Filebeat → Logstash (normalization) → DSIEM (correlation engine)
    ↓                                       ↓
OpenSearch ←─────────────────── Filebeat (alarm shipping)
    ↑
pro-engine (Go sidecar — enrichment/polling)
    ↑
daac-soc-ui-v2 (React/Vite dashboard) ← pro-ui-host (Go static server + OS auth proxy)
```

### Key Components
| Component | Role |
|-----------|------|
| `DSIEM` | Core correlation engine (official open-source SIEM) |
| `pro-engine` | Go sidecar — enriches alerts, polls wazuh-alerts-*, writes siem_events |
| `daac-soc-ui-v2` | React + Vite frontend dashboard |
| `pro-ui-host` | Go static server + OpenSearch auto-auth reverse proxy |
| `deploy_tool` | SSH/SFTP deployment utility for pushing to production |
| `alert-simulator.js` | Node.js simulator that mimics Wazuh alerts for local dev |
| `server-pure.js` | Node.js API backend (:8080) |
| `normalize.js` | Alert normalization layer |
| `noise-filter.js` | Noise/suppression filter |

### Key Architectural Decisions (Already Made — Do Not Revisit)
- ✅ **DSIEM adopted** over custom correlation engine (custom engine had irreconcilable issues)
- ✅ **Two-phase dev strategy:** work locally with `alert-simulator.js`, then deploy via `deploy_tool`
- ✅ **No new npm dependencies** — air-gapped constraint, all shared modules are local files

---

## 3. Task List — Current Status

> **Legend:** ✅ Done | 🔄 In Progress | ⬜ Not Started
> **Overall progress: 8 / 33 tasks (24%)**

---

### PHASE 1: LOCAL DEV — Wire Backend
> Goal: Get the full local pipeline running with Docker

| Status | Task |
|--------|------|
| ✅ Done | Copy `pro-engine-linux` + DSIEM binary + directives into `soc_app/` |
| ✅ Done | Start local OpenSearch + Redis (`docker start dev-opensearch dev-redis`) |
| ✅ Done | Modify `pro-engine` to POST normalized events to DSIEM HTTP endpoint |
| 🔄 In Progress | Create `docker-compose` with DSIEM + Logstash + Filebeat (full pipeline) |
| ⬜ Not Started | Test full pipeline: simulator → Logstash → DSIEM → Filebeat → `siem_alarms-*` |

#### Phase 1 Sub-tasks Currently In Progress
| Status | Task |
|--------|------|
| 🔄 In Progress | Create Filebeat config: ship DSIEM alarm logs → Logstash |
| 🔄 In Progress | Create Logstash pipeline: read `wazuh-alerts` → normalize → DSIEM + `siem_events` |
| 🔄 In Progress | Create Logstash pipeline: receive alarm logs from Filebeat → `siem_alarms` |
| 🔄 In Progress | Create DSIEM directives in proper format (`plugin_id`, `plugin_sid`, stages) |

> ⚠️ **AI: Do not ask — check the files.** Read the actual Filebeat config, Logstash pipeline files, and DSIEM directives directory to determine which of these 4 sub-tasks are genuinely complete.

---

### PHASE 2: FRONTEND — Schema Bridge
> Goal: Make the existing dashboard consume DSIEM alarm data

| Status | Task |
|--------|------|
| ⬜ Not Started | Map DSIEM alarm schema → existing dashboard field expectations |
| ⬜ Not Started | Update `queries.js` to query `siem_alarms-*` alongside `soc-incidents` |
| ⬜ Not Started | Update `api.js` — add DSIEM-specific query functions if needed |
| ⬜ Not Started | Update `Dashboard.jsx` — render DSIEM alarm fields (risk score, title, etc.) |
| ⬜ Not Started | Update `IncidentDetail.jsx` — timeline for DSIEM alarm event structure |
| ⬜ Not Started | Update `IncidentCard.jsx` — display DSIEM risk score + alarm title |
| ⬜ Not Started | Update `EntityInvestigation.jsx` — pivot queries for `siem_alarms-*` |
| ⬜ Not Started | Update `server-pure.js /health` to also proxy `pro-engine :8081` health |

---

### PHASE 3: LOCAL INTEGRATION TEST
> Goal: End-to-end local validation before deploying

| Status | Task |
|--------|------|
| ⬜ Not Started | Full local test: simulator → pro-engine → DSIEM → dashboard rendering |
| ⬜ Not Started | Add missing DSIEM directives (AD Brute Force, FortiGate blocks, CheckPoint) |
| ⬜ Not Started | Fix known issues (`wazuh.manager` entity, source detection labels) |

---

### PHASE 4: BUILD & DEPLOY
> Goal: Ship to production

| Status | Task |
|--------|------|
| ⬜ Not Started | Build frontend (`npm run build`) and verify `dist/` |
| ⬜ Not Started | Prepare release bundle: `pro-engine` + DSIEM + directives + `dist/` + `pro-ui-host` |
| ⬜ Not Started | Update `deploy_tool` paths / `add_pro_engine.py` for production docker-compose |
| ⬜ Not Started | Production smoke test on real Wazuh data |
| ⬜ Quality Gate | QUALITY GATE: Verify enrichment + DSIEM alarm output schema |
| ⬜ Quality Gate | QUALITY GATE: Each view renders correctly with DSIEM alarm data |
| ⬜ Quality Gate | QUALITY GATE: Full E2E — all 12 scenarios, all views, health endpoint |

---

### Progress Summary

```
Phase 1  ███░░░░░  3/5  (60%) — pipeline docker-compose still in progress
Phase 2  ░░░░░░░░  0/8  (0%)
Phase 3  ░░░░░░░░  0/3  (0%)
Phase 4  ░░░░░░░░  0/7  (0%)
─────────────────────────────
Total    ██░░░░░░  8/33 (24%)
```

---

## 4. Longer-Term Rebuild Plan (7 Phases — Background Context)

These run in parallel with the DSIEM integration above and address code quality/stability. They are **not the immediate priority** — Phase 1 DSIEM pipeline comes first.

### Rebuild Phase 1 — Shared Module Extraction
Create a `shared/` folder to eliminate code duplication:
- `shared/config.js` — env-var-driven config (no more hardcoded IPs)
- `shared/source-detection.js` — single `detectSource()` replacing 3 duplicates
- `shared/entity-utils.js` — single `isIP()`, `normalizeEntities()`, `extractEntities()`
- `shared/os-request.js` — single OpenSearch HTTP client with retries + auth
- `shared/date-utils.js` — single `safeFormat()`, `safeDistance()`
- Update `vite.config.js` with `@shared` alias

### Rebuild Phase 2 — Critical Backend Bug Fixes
| Bug | Fix |
|-----|-----|
| `STATE_FILE` vs `ENGINE_STATE_FILE` confusion | Unify to single `STATE_FILE` env var |
| Streaming pointer race condition | Use `reduce()` over ALL alerts for `maxTimestamp` |
| Concurrent tick overlap | Add `ticking = false` guard flag |
| Account compromise hourly bucketing wrong | Replace fixed-bucket with sliding 1-hour window |
| Endpoint activity threshold too low | Change `>= 1` to `>= 3` minimum alerts |
| Incident merge too eager | Require at least 2 shared entities (not just 1) |
| Suppress Redis key wrong source | Use `stats.top_rules` instead of splitting `alert_ids` |
| `incidentAlertsQuery` using wrong `_id` match | Use `{ ids: { values: alertIds } }` |
| Rate limiter memory leak | Add periodic `setInterval` cleanup |
| Global stats only from current batch | Query OpenSearch for 24h rolling aggregation |

### Rebuild Phase 3 — Normalizer & Noise Filter Fixes
- Fix `host` field contamination (exclude `wazuh-manager` from host fallback)
- Fix IPv6 localhost normalizing to `::1` instead of `127.0.0.1`
- Fix URL field missing from `_n` normalized object
- Fix noise filter reading from wrong config source

### Rebuild Phase 4 — API Security Hardening
- Add CSRF protection (require `X-Requested-With` header)
- Add request body size limits (1MB cap)
- Add input validation for incident PATCH
- Add structured JSON logging (`shared/logger.js`)

### Rebuild Phase 5 — Frontend Hardening & UX
- Add React `ErrorBoundary` wrapping `<Routes>`
- Fix Dashboard stale closure bug (`useCallback` on `refresh`)
- Fix Rules view fake tuning (actually call API)
- Fix breadcrumb navigation state (broken on back/forward)
- Add consistent loading/error states

### Rebuild Phase 6 — Alert Simulator & Dev Tooling
- Eliminate duplicated scenario logic in `alert-simulator.js`
- Fix simulator reading wrong state file
- Add `--verify` mode (push alerts → wait 10s → report incidents)

### Rebuild Phase 7 — Scalability & Production Readiness
- Use OpenSearch `_bulk` API for incident upserts
- Add Redis circuit breaker (skip after 3 consecutive failures for 30s)
- Add OpenSearch health check with exponential backoff (3s→6s→12s→24s→60s)
- Add `search_after` pagination for > 2000 alerts
- Add graceful shutdown via `SIGTERM`/`SIGINT`
- Enhance `/health` endpoint with Redis latency, OS cluster health, engine lag

---

## 5. Known Pitfalls & Environment Notes

| Issue | Resolution |
|-------|-----------|
| OpenSearch disk watermark blocks index operations | Monitor disk usage; flush/delete old indices |
| Correlation engine reads `STATE_FILE` not `ENGINE_STATE_FILE` | Rebuild Phase 2 fix |
| OpenSearch 2.14+ requires admin password even with security disabled | Set `OPENSEARCH_INITIAL_ADMIN_PASSWORD` env var |

| Setting | Value |
|---------|-------|
| OpenSearch version | 2.14 (local dev), production version may differ |
| Local dev docker containers | `dev-opensearch`, `dev-redis` |
| Local dev start command | `docker start dev-opensearch dev-redis` |

---

## 6. File Change Map (For Reference)

| File | Rebuild Phase | Action |
|------|-------|--------|
| `shared/config.js` | 1 | **Create** |
| `shared/source-detection.js` | 1 | **Create** |
| `shared/entity-utils.js` | 1 | **Create** |
| `shared/os-request.js` | 1 | **Create** |
| `shared/date-utils.js` | 1 | **Create** |
| `shared/logger.js` | 4 | **Create** |
| `src/components/shared/ErrorBoundary.jsx` | 5 | **Create** |
| `vite.config.js` | 1 | Modify |
| `correlation-engine.js` | 1,2,3,7 | Heavy modify |
| `server-pure.js` | 1,2,4,7 | Heavy modify |
| `normalize.js` | 3 | Modify |
| `alert-simulator.js` | 2,6 | Modify |
| `noise-filter.js` | 1 | Modify |
| `src/utils/queries.js` | 2,3 | Modify |
| `src/App.jsx` | 5 | Modify |
| `src/views/Dashboard.jsx` | 5 | Modify |
| `src/views/Rules.jsx` | 5 | Modify |
| `src/views/IncidentDetail.jsx` | 1,5 | Modify |
| `src/views/EntityInvestigation.jsx` | 1,5 | Modify |
| `src/views/Sources.jsx` | 1,5 | Modify |

---

## 7. Backward Compatibility Guarantees (Do Not Break These)
- All phases maintain existing `soc-incidents` and `wazuh-alerts-*` index schemas
- No OpenSearch reindexing required
- The `_n` normalized object format is unchanged (Phase 3 only adds `url` field — additive)
- Frontend API contract (`/api/*`) is preserved
- **No new npm dependencies**

---

## ✅ AI: Your First Steps When Reading This

1. **Read the project directory** — don't rely solely on the statuses in this document, verify them from the actual files
2. **Produce a short status report** — list what you found to be truly done, partially done, and untouched
3. **Identify the single next incomplete task** and begin working on it immediately
4. Only ask Adrian something if you encounter a genuine ambiguity that cannot be resolved by reading the code

