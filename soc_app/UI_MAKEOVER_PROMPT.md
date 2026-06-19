# SOC Platform — Total UI Rebuild from Scratch

You are a senior frontend architect and UI/UX designer specializing in cybersecurity dashboards and SOC (Security Operations Center) platforms.

The codebase you're about to analyze is a **working prototype** — it was built fast to prove the concept. It works, but it was never designed for production. Your job is to:

1. **Deep-scan every file** in the codebase
2. **Catalog every issue** — architectural, UX, performance, maintainability, security
3. **Design the production-grade replacement** from the ground up — not patching the prototype, but building what it should have been

---

## STEP 1: FULL CODEBASE ANALYSIS (Do this FIRST, before proposing anything)

You MUST read every file listed below. For each file, document:
- What it does
- Every issue you find (bugs, anti-patterns, missing patterns, smells)
- What should be kept vs rewritten vs deleted

### Files to Read (read ALL of them, do not skip any):

**Entry & Config:**
- `src/App.jsx` — Route definitions, global state, nav structure
- `src/App.css` — The ~1400 line monolithic stylesheet (READ EVERY LINE — identify every class, check for dead CSS, class name collisions, specificity issues, inconsistent patterns)
- `src/main.jsx` — Entry point
- `src/styles/tokens.css` — CSS custom properties (design tokens)
- `vite.config.js` — Build configuration
- `package.json` — Dependencies

**Components (read every .jsx and .css file):**
- `src/components/incidents/IncidentCard.jsx`
- `src/components/incidents/IncidentRow.jsx` + `IncidentRow.css`
- `src/components/incidents/TimelineEvent.jsx`
- `src/components/layout/TopNav.jsx` + `TopNav.css`
- `src/components/layout/TimeRangePicker.jsx` + `TimeRangePicker.css`
- `src/components/shared/EntityPill.jsx` + `EntityPill.css`
- `src/components/shared/SeverityBadge.jsx`
- `src/components/shared/StatusPill.jsx` + `StatusPill.css`

**Hooks:**
- `src/hooks/useIncidentState.js`

**Utilities:**
- `src/utils/api.js` — HTTP client
- `src/utils/entities.js` — Entity extraction + noise filtering
- `src/utils/queries.js` — OpenSearch query builders
- `src/utils/source.js` — Source detection logic

**Views (read every line — these are the main pages):**
- `src/views/Dashboard.jsx`
- `src/views/IncidentDetail.jsx`
- `src/views/Investigate.jsx`
- `src/views/EntityInvestigation.jsx`
- `src/views/Sources.jsx`
- `src/views/Rules.jsx`

**Backend (read to understand the data layer the frontend consumes):**
- `server-pure.js` — HTTP server, API proxy, PATCH/suppress endpoints
- `correlation-engine.js` — Alert normalization, dedup, correlation pipeline, incident building
- `normalize.js` — Alert field extraction, MITRE ATT&CK mapping
- `noise-filter.js` — Noise IP/domain/user filtering

**System Documentation (read for full context):**
- `HOME_DEV_REFERENCE.md` — Complete system reference (1572 lines): API endpoints, data schemas, alert formats, correlation rules, deployment, credentials, environment. This is the source of truth for how the system works.

### For each file, produce a table row like this:
| File | Lines | Purpose | Issues Found (numbered) | Verdict: Keep / Rewrite / Delete |

---

## STEP 2: ISSUE CATALOG

After reading everything, produce a **comprehensive issue catalog** organized by category. Number every issue. Be specific — reference file names, line numbers, function names, class names.

### Categories:
1. **Architecture** — State management, data flow, file organization, separation of concerns
2. **CSS / Styling** — Dead code, naming collisions, specificity wars, missing design tokens, inconsistent patterns
3. **Component Design** — God components (too many responsibilities), prop drilling, missing composition, hardcoded data
4. **Data Fetching** — Race conditions, missing loading states, no caching, no retry, no error handling, redundant calls
5. **Type Safety** — Missing types, implicit any, undocumented prop shapes, unsafe casts
6. **UX / Interaction** — Confusing flows, missing feedback, no keyboard support, inaccessible elements
7. **Performance** — Unnecessary re-renders, missing memoization, large bundle, no code splitting, no virtualization
8. **Accessibility** — Missing ARIA, poor focus management, no skip links, color-only indicators
9. **Security** — Hardcoded credentials, exposed endpoints, XSS vectors
10. **Maintainability** — Magic numbers, duplicated logic, no documentation, inconsistent patterns
11. **Testing** — Zero test coverage, no test infrastructure

---

## STEP 3: PRODUCTION ARCHITECTURE BLUEPRINT

Now design the replacement. This is NOT a refactor of the prototype — this is building it right from scratch.

### 3.1 Technology Decisions
For each decision, state what you chose and WHY:
- **TypeScript** — Strict mode. Define every interface.
- **Styling** — CSS Modules vs Tailwind CSS vs styled-components. Pick ONE. Justify against: bundle size, air-gapped build constraint, SOC dark theme, existing tokens.css.
- **State Management** — TanStack Query for server state. Zustand for UI state. Explain the boundary between them.
- **Data Layer** — Typed hooks wrapping TanStack Query. Every API call goes through a typed hook.
- **Routing** — Typed routes with react-router v6. Lazy-loaded pages.
- **Build** — Must produce static `dist/` via Vite. No CDN at runtime. All assets bundled.

### 3.2 Directory Structure
Propose the complete directory tree. Every folder, every file. Like this:
```
src/
├── app/
│   ├── App.tsx
│   ├── routes.ts
│   └── providers.tsx
├── components/
│   ├── ui/          # Design system primitives
│   ├── layout/      # Nav, sidebar, page shells
│   ├── incidents/   # Incident-specific components
│   ├── entities/    # Entity-specific components
│   └── charts/      # Chart components
├── hooks/           # Custom hooks (data, UI, effects)
├── lib/             # API client, query builders, utilities
├── pages/           # Route-level page components
├── stores/          # Zustand stores
├── styles/          # Global styles, tokens, Tailwind config
└── types/           # TypeScript interfaces and types
```
(Adjust as you see fit — the above is just a starting point)

### 3.3 Type Definitions
Define every TypeScript interface needed:
```typescript
// These are EXAMPLES — define the REAL ones based on what you read in the codebase
interface Alert { ... }
interface Incident { ... }
interface Entity { ... }
interface CorrelationEvidence { ... }
interface TimeRange { ... }
interface ApiError { ... }
// ... etc
```
Base these on the ACTUAL data structures you found in `correlation-engine.js`, `server-pure.js`, and the frontend utils. Not guesses.

### 3.4 API Client Design
Define the typed API client:
```typescript
// Example — define the REAL functions based on actual API endpoints
const api = {
  incidents: {
    list: (filters: IncidentFilters) => Promise<IncidentListResponse>,
    detail: (id: string) => Promise<Incident>,
    update: (id: string, patch: IncidentPatch) => Promise<Incident>,
  },
  alerts: {
    search: (query: SearchQuery) => Promise<AlertSearchResponse>,
  },
  // ... etc
}
```
Map every endpoint from `server-pure.js` and `HOME_DEV_REFERENCE.md` Section 12.

### 3.5 Hook Architecture
Define every custom hook:
```typescript
// Example — define the REAL hooks based on actual data fetching patterns
function useIncidents(filters: IncidentFilters): UseQueryResult<IncidentListResponse>
function useIncidentDetail(id: string): UseQueryResult<Incident>
function useAlertSearch(query: SearchQuery): UseQueryResult<AlertSearchResponse>
function useIncidentActions(): { updateStatus, suppress, bulkAction }
function useTimeRange(): [TimeRange, setTimeRange]
function useKeyboardNavigation(items, onSelect): KeyboardHandlers
// ... etc
```

### 3.6 Component API
For every major component, define its props interface:
```typescript
// Example
interface IncidentTableProps {
  incidents: Incident[]
  isLoading: boolean
  selectedIds: Set<string>
  onSelectionChange: (ids: Set<string>) => void
  onRowClick: (id: string) => void
  sortBy: SortField
  onSortChange: (field: SortField) => void
  page: number
  pageSize: number
  totalCount: number
  onPageChange: (page: number) => void
}
```

### 3.7 Data Flow Diagrams
For each page, draw the data flow:
```
Dashboard:
  useIncidents(filters) → IncidentTable
  useSeverityCounts(range) → SeveritySummary
  useTimeRange() → TimeRangePicker → updates filters → triggers refetch
```

### 3.8 Design System
Define the primitive component library:
- List every reusable primitive: `Button`, `Badge`, `Card`, `Table`, `Modal`, `Drawer`, `Dropdown`, `Tabs`, `Tooltip`, `Toast`, `Input`, `Select`, `Checkbox`, `Skeleton`, `EmptyState`, `ErrorState`
- For each: props interface, visual description, where it's used
- Map to the existing `tokens.css` variables — which tokens to keep, which to add

### 3.9 Page Designs
For each page, describe the layout in detail:

**Dashboard (`/`):**
- What the analyst sees first when they open the app
- Information hierarchy: severity counts (Level 1) → top threats (Level 2) → full list (Level 3)
- What filters are available, how they interact
- What happens when there are zero incidents
- What happens during loading

**Incident Detail (`/incident/:id`):**
- Timeline visualization (not just a list — show temporal gaps, grouping, entity connections)
- Entity panel (which entities involved, their relationships)
- Correlation evidence (WHY these alerts were grouped)
- Action panel (status change, notes, suppress)
- Raw alert expansion (on demand, not always visible)

**Investigate (`/investigate`):**
- Guided mode: entity type selector → input → search → results
- Advanced mode: raw OpenSearch query editor (behind toggle)
- Query templates: configurable, saved queries
- Results: paginated, exportable

**Entity Investigation (`/entity/:type/:value`):**
- What data is shown for each entity type (IP vs user vs host)
- Related incidents, alert history, entity bindings from Redis

**Sources (`/sources`):**
- Per-source tabs with alert counts and last-seen timestamps
- Alert sample viewer per source

**Rules (`/rules`):**
- Rule fire counts, sortable table
- Click-through to filtered incident list

**Analytics (`/analytics`) — NEW PAGE:**
- Volume trends (hourly/daily/weekly)
- Source distribution pie chart
- Severity distribution
- Time-of-day heatmap
- Top rules bar chart

### 3.10 Keyboard Navigation
Define the complete keyboard shortcut map:
| Key | Context | Action |
|-----|---------|--------|
| `j` | Incident list | Move down |
| `k` | Incident list | Move up |
| `Enter` | Incident list | Open selected |
| `Esc` | Any page | Go back / close modal |
| `/` | Any page | Focus search |
| `Ctrl+K` | Global | Open command palette |
| `s` | Incident detail | Cycle status |
| `?` | Any page | Show keyboard shortcuts |

---

## STEP 4: PHASED BUILD PLAN

Structure the rebuild as **5 phases**. Each phase must be independently deployable — the app must work after each phase.

### Phase 1: Foundation (estimated ~40h)
- TypeScript setup, strict config
- Tailwind CSS or CSS Modules setup + Tailwind config or CSS token migration
- Design system primitives (all components in 3.8)
- Typed API client (3.4)
- React Query setup + all hooks (3.5)
- Error boundaries + toast system
- Typed routing with lazy loading
- Zustand stores for UI state (sidebar, theme, time range)

### Phase 2: Core Pages (estimated ~60h)
- Dashboard rebuild (3.9 Dashboard spec)
- Incident list with pagination, sorting, filtering
- Incident detail rebuild (3.9 IncidentDetail spec)
- TopNav rebuild with real-time counts

### Phase 3: Secondary Pages (estimated ~40h)
- Investigate rebuild (guided + advanced modes)
- Entity Investigation rebuild
- Sources rebuild
- Rules rebuild

### Phase 4: Power Features (estimated ~30h)
- Keyboard navigation (3.10)
- Command palette (Ctrl+K)
- Browser notifications for critical incidents
- Bulk actions (select → close/suppress multiple)
- PDF/JSON export for incident evidence
- Analytics page (3.9 Analytics spec)

### Phase 5: Polish (estimated ~20h)
- Animations and transitions
- Responsive layout fixes
- Accessibility audit (WCAG 2.1 AA)
- Performance: virtualized incident list, lazy chart loading, code splitting
- Dark/light theme toggle
- Final cross-browser testing

### For each phase, provide:
1. **Exact file list** — Every file to create or modify, with full path
2. **Dependencies** — Which npm packages are needed (and why)
3. **What works after this phase** — What the analyst can do with the app at this point
4. **Risk assessment** — What could go wrong, what needs extra attention
5. **Testing strategy** — What to test, how

---

## STEP 5: WHAT TO KEEP FROM THE PROTOTYPE

These pieces are solid and should be ported (not rewritten from scratch):
- **Backend** — `server-pure.js`, `correlation-engine.js`, `normalize.js`, `noise-filter.js` — untouched
- **Query builders** (`queries.js`) — Port to TypeScript, keep all query logic
- **Entity extraction** (`entities.js`) — Port to TypeScript, keep logic + noise filtering
- **Source detection** (`source.js`) — Port to TypeScript, keep logic
- **Color tokens** (`tokens.css`) — Expand the variable set, keep existing values
- **Status management concept** (`useIncidentState.js`) — Rebuild with Zustand + optimistic updates

These pieces must be **completely replaced**:
- `App.css` — 1400 lines of unscoped CSS → component-scoped styles
- `Dashboard.jsx` — God component → multiple focused components + hooks
- `IncidentDetail.jsx` — Mixed logic/rendering → separated concerns
- `Investigate.jsx` — Raw query UI → guided wizard + advanced toggle

---

## CONSTRAINTS (non-negotiable)
1. **Frontend only** — Do NOT change any backend file (`server-pure.js`, `correlation-engine.js`, `normalize.js`, `noise-filter.js`)
2. **Same data model** — Work with existing `soc-incidents` and `wazuh-alerts-*` OpenSearch schemas. Do not propose new indices or field mappings.
3. **Air-gapped** — No CDN, no external fonts at runtime. Everything bundled in `dist/`. No runtime network dependencies.
4. **Vite build** — Must produce static `dist/` folder. Current build: `vite build --mode development` (the server is air-gapped and has Windows rollup binaries, not Alpine-compatible). This will be fixed when npm is available.
5. **Single user** — One analyst. No multi-user, no RBAC, no team features.
6. **API proxy** — All API calls go through `/api/*` proxy on `:8080`. Do not bypass it.
7. **Minimal dependencies** — Only add: TypeScript, styling solution, TanStack Query, Zustand. Justify any additional dependency.

---

## SYSTEM CONTEXT

**What this system does:** A single security analyst at DAAC monitors a network with ~120 agents reporting to Wazuh. Alerts flow from FortiGate firewalls, CheckPoint firewalls, Active Directory, Exchange Server, Windows servers, and Linux syslog. A background correlation engine groups related alerts into security incidents (brute force, lateral movement, account compromise, recon, etc.). The analyst triages incidents, investigates entities, and manages the security posture.

**Current infrastructure:**
- Server: `10.200.131.63` (Ubuntu, Docker)
- OpenSearch: `:9200` (admin:Admin123)
- Dashboard: `:8080` (soc-admin:SocAdmin2026!)
- OpenSearch Dashboards: `:5601`
- Air-gapped — no internet, everything deployed via pscp + plink

**Data volumes (per day):**
- ~5,000-15,000 raw alerts in `wazuh-alerts-*`
- ~50-200 correlated incidents in `soc-incidents`
- ~30-80 entities in `soc-entities`

**Alert sources and their fields:** (defined in HOME_DEV_REFERENCE.md Sections 5.1-5.6)
- FortiGate: `data.dstip`, `data.srcip`, `data.action`, `data.logdesc`
- CheckPoint: `data.dst`, `data.src`, `data.action`, `data.i/f_dir`
- Active Directory: `data.win.system.eventID` (4624, 4625, 4740, etc.), `data.win.eventdata.targetUserName`
- Exchange: `data.win.system.eventID` (1, 2, 3), `data.win.eventdata.User`
- Linux: `data.title`, `data.srcip`, `full_log`
- Wazuh internal: rule 5710 (brute force), 6010 (port scan), 5800 (rootcheck)

**Correlation rules produce incidents with:**
- Priority levels: 40 (firewall), 50 (recon), 60 (brute force), 70 (account compromise), 80 (lateral movement)
- Volume-weighted severity: base_severity × (1 + log10(alert_count))
- MITRE ATT&CK tags: T1110, T1078, T1046, T1590, T1021, etc.
- 4-hour merging window for incidents with shared entities

**Full system reference:** See `HOME_DEV_REFERENCE.md` (1572 lines, 38 sections) for complete API endpoints, data schemas, correlation rule details, Redis key formats, deployment workflow, and more.

---

## OUTPUT FORMAT

Your response should be structured exactly like this:

```
## ANALYSIS RESULTS

### File-by-File Analysis
(table for every file)

### Issue Catalog
(numbered list by category — every issue found)

## PRODUCTION ARCHITECTURE

### Technology Decisions
### Directory Structure
### Type Definitions
### API Client
### Hook Architecture
### Component APIs
### Data Flow Diagrams
### Design System
### Page Designs

## BUILD PLAN

### Phase 1: Foundation
### Phase 2: Core Pages
### Phase 3: Secondary Pages
### Phase 4: Power Features
### Phase 5: Polish

### Total Effort Estimate
### Risk Assessment
```

Be thorough. Be specific. Include code examples for key type definitions and component APIs. This plan will be the blueprint for building the production system.
