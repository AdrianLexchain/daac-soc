# SOC Dashboard Workflow Plan — FortiSIEM-Style Best Practice

> **Purpose:** Define the complete analyst workflow for the DAAC SOC platform, from login to incident closure, modeled on enterprise SIEM best practices (FortiSIEM / Splunk SOAR / Chronicle).
> **Audience:** SOC analysts (2-person team), SOC manager, future developers.
> **Status:** Requirements document — some features exist, many need building.

---

## Table of Contents

1. [Analyst Login & Landing](#1-analyst-login--landing)
2. [Incident Queue (Triage View)](#2-incident-queue-triage-view)
3. [Incident Detail View](#3-incident-detail-view)
4. [Timeline & Alert Rollup](#4-timeline--alert-rollup)
5. [Entity Investigation (Pivoting)](#5-entity-investigation-pivoting)
6. [Status Workflow](#6-status-workflow)
7. [False Positive Handling](#7-false-positive-handling)
8. [Hunting & Search](#8-hunting--search)
9. [Metrics & Reporting](#9-metrics--reporting)
10. [Escalation & Notifications](#10-escalation--notifications)
11. [Implementation Roadmap](#11-implementation-roadmap)

---

## 1. Analyst Login & Landing

### 1.1 Authentication
- **What exists:** Basic Auth on all routes (`soc-admin` / `SocAdmin2026!`)
- **Gap:** No session management — every request sends the Basic header. No "remember me".
- **Best practice:** Add JWT token-based sessions (1-hour expiry, refresh token). Store token in `localStorage`. Include `Authorization: Bearer <token>` on API calls.

### 1.2 Landing Page (Post-Login)

```
┌─────────────────────────────────────────────────────────────────────┐
│  DAAC SOC Platform                                    [ Analyst ]  │
│  Dashboard v2.1                                          [Logout]  │
├─────────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌────────┐│
│  │ 🔴 Critical  │  │ 🟠 High      │  │ 🟡 Medium    │  │  Open  ││
│  │      3       │  │     12       │  │     28       │  │   43   ││
│  └──────────────┘  └──────────────┘  └──────────────┘  └────────┘│
│                                                                     │
│  ┌──────────────────────────┐  ┌──────────────────────────────┐  │
│  │ Top Source IPs (24h)     │  │ Top Rules Triggered (24h)    │  │
│  │ 192.168.5.107  |  1,245 │  │ Firewall Drops    |  892    │  │
│  │ 192.168.3.53   |    678 │  │ Account Compromise|   12   │  │
│  │ 10.200.128.8   |    445 │  │ Brute Force       |    8   │  │
│  └──────────────────────────┘  └──────────────────────────────┘  │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐│
│  │ Recent Incidents (auto-refresh every 30s)                      ││
│  │ [🔴] INC-20260605-CE4763  Brute Force — GRIGORE.ZAICA  2m ago ││
│  │ [🟠] INC-20260605-3EE971  Firewall Drops — 192.168.190.32    ││
│  │ [🟡] INC-20260605-594D0C  Account Compromise — VICTORIA...    ││
│  └──────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

**Key behaviors:**
- Auto-refresh every 30 seconds (not real-time WebSocket — polling is fine for 2 analysts)
- Click any severity card → filter incident list to that severity
- Click any incident → open detail view

---

## 2. Incident Queue (Triage View)

### 2.1 Default View

**Sort:** `last_seen DESC` (most recently active incidents first)  
**Filter defaults:** `status: open` only (analysts can toggle to see "investigating", "escalated", "closed")

### 2.2 Incident Row Layout

```
┌──────────────────────────────────────────────────────────────────────────────────────────┐
│ 🔴  INC-20260605-CE4763  Brute Force from 192.168.211.65          12:17  [Investigate] │
│     GRIGORE.ZAICA  |  DESKTOP-ABC  |  12 alerts  |  T1110  |  AD + FortiGate          │
│     [open]  🔴 Critical  →  Last activity: 2 minutes ago                                │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

**Fields per row:**
- **Severity badge:** Color-coded dot + text (critical/high/medium/low)
- **Incident ID:** Clickable, links to detail view
- **Title:** Human-readable summary
- **Entity pills:** Source IP, user, host — click to pivot search
- **Alert count:** Number of alerts in incident
- **MITRE tactic:** Tactic ID + name (e.g., T1110 — Brute Force)
- **Sources:** Icons for data sources (FortiGate, AD, Exchange, Checkpoint)
- **Status pill:** Dropdown to change status inline
- **Last activity:** Time since last alert added
- **Actions:** `[Investigate]` → opens detail; `[Suppress]` → quick FP mark

### 2.3 Filters & Search

```
┌────────────────────────────────────────┐
│ Status: [Open ▼]  Severity: [All ▼]   │
│ Source: [All ▼]   Time: [Last 4h ▼]    │
│ Search: [____________________] [🔍]   │
└────────────────────────────────────────┘
```

**Filter criteria:**
- Status: open / investigating / escalated / closed / false_positive
- Severity: critical / high / medium / low / all
- Source: FortiGate / AD / Exchange / Checkpoint / Windows / all
- Time range: last 1h / 4h / 24h / 7d / custom
- Free-text search: matches title, entities, analyst notes

---

## 3. Incident Detail View

### 3.1 Header Section

```
┌────────────────────────────────────────────────────────────────────────────┐
│ 🔴 INC-20260605-CE4763 — Brute Force from 192.168.211.65                   │
│                                                                             │
│  Status: [Open ▼] → Investigating / Escalated / Closed / False Positive │
│  Severity: 🔴 Critical (score: 15)                                        │
│  Analyst: [________________]  Assign to me                                 │
│  Analyst Notes:                                                            │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │ Confirmed brute force on GRIGORE.ZAICA. Reset password and enabled │  │
│  │ MFA. User notified.                                                 │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
│  [Save Notes]                                                               │
│                                                                             │
│  Entities:  📍 192.168.211.65  👤 GRIGORE.ZAICA  🖥️ DESKTOP-ABC        │
│  Sources:   FortiGate (8 alerts)  AD (4 alerts)                           │
│  Time:      First seen: 12:02:42  |  Last seen: 12:17:14 (15 min span)   │
│  MITRE:     T1110 — Brute Force  |  Kill Chain: Credential Access          │
└────────────────────────────────────────────────────────────────────────────┘
```

**Interactions:**
- **Status dropdown:** Changes incident status. Triggers:
  - `open → investigating`: Sets `assigned_to = current_analyst`, timestamp
  - `investigating → escalated`: Adds escalation note, optional email/Slack notification
  - `any → closed`: Requires resolution notes, sets `closed_at` timestamp
  - `any → false_positive`: Triggers suppression logic (Task 2 already done)
- **Entity pills:** Click any entity → search all incidents containing that entity
- **"Assign to me"**: One-click self-assignment (sets `assigned_to` field)

### 3.2 Tabs

```
[ Timeline ] [ Raw Alerts ] [ Entity Graph ] [ Related Incidents ]
```

**Timeline tab (default):** See Section 4  
**Raw Alerts tab:** Table of all individual alerts with sort/filter  
**Entity Graph tab:** Visual graph of IP↔User↔Host relationships  
**Related Incidents tab:** Other incidents sharing entities (past 7 days)

---

## 4. Timeline & Alert Rollup

### 4.1 Timeline Grouping Logic

**Group consecutive identical alerts by:** `(source_type, rule_id, source_ip)`  
**Display as:** Collapsible card with count and time range

```
┌────────────────────────────────────────────────────────────────────────────┐
│ ▼ [FortiGate] Firewall Drops — 47 alerts (12:02 → 12:17)  [192.168.5.107] │
│   ─────────────────────────────────────────────────────────────────────    │
│   12:02:42  🔴 Rule 100115  URL blocked  →  https:// malicious.com        │
│   12:03:15  🔴 Rule 100115  URL blocked  →  https:// malicious.com        │
│   12:04:01  🔴 Rule 100115  URL blocked  →  https:// phishing.net        │
│   ... (44 more)                                                          │
│   12:17:14  🔴 Rule 100115  URL blocked  →  https:// c2-server.ru        │
└────────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────────────────────────────────────────────────────┐
│ ▶ [AD] Failed Logon — 3 alerts (12:05 → 12:08)  [GRIGORE.ZAICA]          │
│   (click to expand individual events)                                     │
└────────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────────────────────────────────────────────────────┐
│ ▶ [AD] Successful Logon — 1 alert  [GRIGORE.ZAICA]                        │
│   (click to expand)                                                      │
└────────────────────────────────────────────────────────────────────────────┘
```

**What makes groups:**
- Same `source_type` (FortiGate, AD, etc.)
- Same `rule_id`
- Same `source_ip` (or user, if no IP)
- Within 5 minutes of each other → same group

**Single alert (no group):** Rendered as individual row, no expand/collapse.

### 4.2 Alert Detail Expansion

Click any alert → slide-out panel or modal:
```
┌─────────────────────────────────┐
│ Alert Detail — 12:02:42       │
│ ─────────────────────────────── │
│ Rule:    100115 — URL blocked  │
│ Source:  FortiGate (192.168.200.25) │
│ User:    GRIGORE.ZAICA         │
│ IP:      192.168.5.107         │
│ Action:  blocked               │
│ URL:     https://malicious.com │
│                               │
│ [View Raw Alert JSON]         │
│ [Search this IP in all alerts]│
└─────────────────────────────────┘
```

---

## 5. Entity Investigation (Pivoting)

### 5.1 Entity Click Behavior

**Click any entity pill** (IP, user, host) → Opens entity investigation panel:

```
┌────────────────────────────────────────────────────────────────────────────┐
│ Entity: 192.168.5.107                                                       │
│ ─────────────────────────────────────────────────────────────────────────── │
│                                                                             │
│ Overview:                                                                   │
│   Type: Internal IP (RFC 1918)                                              │
│   First seen: 2026-06-01  |  Last seen: 2026-06-05 12:17                    │
│   Total alerts: 1,245  |  Total incidents: 23                              │
│   Associated users: GRIGORE.ZAICA, TATIANA.DIMITROVA                       │
│                                                                             │
│ Activity Timeline:                                                          │
│   [mini chart: alerts per hour over last 7 days]                           │
│                                                                             │
│ Recent Incidents:                                                         │
│   INC-20260605-CE4763  Brute Force           12:17  🔴 Critical        │
│   INC-20260604-1FAE6B  Correlated activity    15:47  🟡 Low            │
│   INC-20260603-XXXXXX  Firewall Drops          09:22  🟡 Low            │
│                                                                             │
│ Raw Alerts (last 24h):                                                     │
│   [table: timestamp, rule, description, source]                           │
└────────────────────────────────────────────────────────────────────────────┘
```

### 5.2 Entity Graph (Visual)

```
┌─────────────────────────────────────────────────────────────┐
│ Entity Graph — INC-20260605-CE4763                         │
│                                                             │
│              ┌──────────────┐                               │
│              │ DESKTOP-ABC  │                               │
│              └──────┬───────┘                               │
│                     │                                       │
│    ┌────────────────┼────────────────┐                    │
│    │                │                │                    │
│ ┌──▼───┐      ┌────▼────┐      ┌────▼────┐               │
│ │192.168│      │GRIGORE  │      │192.168  │               │
│ │.211.65│      │.ZAICA   │      │.5.107   │               │
│ └──┬───┘      └────┬────┘      └──┬────┘               │
│    │               │              │                        │
│    │         ┌─────▼─────┐        │                        │
│    │         │TATIANA   │        │                        │
│    │         │.DIMITROVA│        │                        │
│    │         └──────────┘        │                        │
│    │                             │                        │
│    └──────────────┬──────────────┘                        │
│                   │                                       │
│              ┌────▼────┐                                  │
│              │ FortiGate│                                  │
│              └─────────┘                                  │
└─────────────────────────────────────────────────────────────┘
```

**Nodes:** IPs, users, hosts, sources  
**Edges:** Shared incidents, logon events, network flows  
**Click any node:** Pivot to that entity's investigation panel

---

## 6. Status Workflow

### 6.1 State Machine

```
┌───────┐    investigate     ┌─────────────┐    escalate     ┌───────────┐
│ open  │ ──────────────────→│investigating│ ──────────────→│ escalated │
└───┬───┘                    └──────┬──────┘                └─────┬─────┘
    │                               │                             │
    │ close/FP                      │ close/FP                    │ close/FP
    │                               │                             │
    ▼                               ▼                             ▼
┌─────────┐                   ┌─────────┐                   ┌─────────┐
│ closed  │                   │ closed  │                   │ closed  │
│false_pos│                   │resolved │                   │resolved │
└─────────┘                   └─────────┘                   └─────────┘
```

### 6.2 Status Definitions & Required Fields

| Status | Meaning | Required on transition |
|---|---|---|
| `open` | New incident, unassigned | None |
| `investigating` | Analyst actively working | `assigned_to`, `analyst_notes` (optional) |
| `escalated` | Beyond analyst authority / needs L2 | `escalation_reason`, `escalated_to` |
| `closed` | Resolved | `resolution_notes`, `closed_at` |
| `false_positive` | Not a real incident | `analyst_notes` (why it's FP) |

### 6.3 Status Change Side Effects

**open → investigating:**
- Set `assigned_to = current_analyst_username`
- Set `investigating_at = now`
- Dashboard: incident moves from "Unassigned" to "My Incidents"

**investigating → escalated:**
- Set `escalated_at = now`, `escalated_to = manager_or_L2`
- Trigger notification (email/Slack) to escalation target
- Dashboard: incident appears in "Escalated" queue for manager

**any → closed / false_positive:**
- Set `closed_at = now`, `resolution = 'resolved' | 'false_positive'`
- If false_positive: run suppression logic (Task 2 already done)
- Incident no longer appears in default "Open" view
- Can still be found via "Closed" filter

---

## 7. False Positive Handling

### 7.1 Suppression Types

**Already implemented (Task 2):**
- **By rule + IP:** `suppress:{rule_id}:{source_ip}` → 7 days
- **By IP only:** `suppress:*:{source_ip}` → 7 days
- **By user:** `suppress:user:{username}` → 7 days

**Still needed:**
- **By rule only:** `suppress:rule:{rule_id}` → e.g., "always ignore rule 100114 for FortiGate URL blocks"
- **By subnet:** `suppress:subnet:192.168.5.0/24` → ignore entire subnet
- **By time:** `suppress:schedule:{rule_id}` → e.g., "ignore between 18:00-08:00"

### 7.2 Suppression UI

```
┌─────────────────────────────────────────────────────────────┐
│ Mark as False Positive — INC-20260605-CE4763             │
│ ─────────────────────────────────────────────────────────── │
│                                                             │
│ ☑ Suppress this specific alert pattern (rule + IP)         │
│ ☑ Suppress all alerts from this IP                          │
│ ☐ Suppress this rule entirely (all IPs)                    │
│ ☐ Suppress this user (all IPs)                             │
│                                                             │
│ Duration: [ 7 days ▼ ]  (options: 1h, 1d, 7d, 30d, forever)│
│                                                             │
│ Reason: [______________________________________________]   │
│         "Known backup script" / "Legitimate admin activity"  │
│                                                             │
│ [ Confirm Suppression ]  [ Cancel ]                        │
└─────────────────────────────────────────────────────────────┘
```

### 7.3 Suppression Audit Log

Every suppression action should be logged:
```json
{
  "timestamp": "2026-06-05T12:30:00Z",
  "analyst": "adrian.manole",
  "action": "suppress",
  "incident_id": "INC-20260605-CE4763",
  "patterns": ["suppress:100115:192.168.5.107"],
  "duration_seconds": 604800,
  "reason": "Known backup script running nightly"
}
```

---

## 8. Hunting & Search

### 8.1 Global Search Bar

**Location:** Top of every page  
**Function:** Free-text search across all indices

```
┌────────────────────────────────────────────────────────────────────────────┐
│ 🔍 Search: [________________________________________] [Search] [Advanced] │
└────────────────────────────────────────────────────────────────────────────┘
```

**Search targets:**
- Incident titles, IDs, analyst notes
- Alert rule descriptions, raw log fields
- Entity values (IP, user, host)

**Results grouped:**
- Incidents (priority)
- Individual alerts (if no incident)
- Entity matches

### 8.2 Advanced Search

```
┌─────────────────────────────────────────────────────────────┐
│ Advanced Search                                             │
│ ─────────────────────────────────────────────────────────── │
│ Index: [ soc-incidents ▼ ]  (soc-incidents / wazuh-alerts)│
│ Query: { "term": { "entities.source_ips": "192.168.5.107" }}│
│ Time:  [ Last 24h ▼ ]                                        │
│ [ Search ]                                                  │
└─────────────────────────────────────────────────────────────┘
```

**Pre-built query templates:**
- "All incidents for user X in last 7 days"
- "All brute force attempts (T1110) this month"
- "Incidents with >10 alerts"
- "All closed false positives"

### 8.3 Hunt Playbooks

Saved searches that analysts can run periodically:

| Hunt Name | Query | Frequency |
|---|---|---|
| New admin accounts | `rule.groups: "windows" AND data.win.eventdata.TargetUserName: *admin*` | Daily |
| Off-hours VPN logins | `source: fortigate AND rule.id: 100136` | Weekly |
| Lateral movement patterns | `rule_type: lateral_movement` | Weekly |
| Unresolved critical | `status: open AND severity: critical` | Every shift |

---

## 9. Metrics & Reporting

### 9.1 SOC Metrics Dashboard

```
┌────────────────────────────────────────────────────────────────────────────┐
│ SOC Metrics — Last 24 Hours                                               │
│ ─────────────────────────────────────────────────────────────────────────── │
│                                                                             │
│  Incidents:  Created: 45  |  Closed: 38  |  Open: 7  |  Escalated: 0       │
│                                                                             │
│  Breakdown:  🔴 Critical: 3  |  🟠 High: 12  |  🟡 Medium: 18  |  🟢 Low: 12│
│                                                                             │
│  MTTR (Mean Time to Resolution):  4.2 hours                                │
│  MTTD (Mean Time to Detection):  2.1 minutes                             │
│  False Positive Rate:  8% (4 of 50)                                      │
│                                                                             │
│  Top Analysts:                                                            │
│    adrian.manole:  22 closed  |  avg resolution: 3.5h                      │
│    analyst2:       16 closed  |  avg resolution: 5.1h                      │
│                                                                             │
│  Top Source IPs (by incident count):                                        │
│    192.168.5.107:  8 incidents  |  1,245 alerts                           │
│    192.168.3.53:   5 incidents  |    678 alerts                           │
└────────────────────────────────────────────────────────────────────────────┘
```

**Metrics to compute:**
- MTTR: `avg(closed_at - created_at)` per incident
- MTTD: `avg(first_alert_time - incident_creation_time)` (already near-zero with 3s polling)
- False positive rate: `count(false_positive) / count(total_closed)`
- Top rules triggering
- Top source IPs / users
- Alert volume trends (alerts per hour)

### 9.2 Shift Handover Report

Auto-generated at shift change:
```
Shift Report — 2026-06-05 08:00 to 20:00
─────────────────────────────────────────
Analyst on duty: adrian.manole

Open incidents at shift end: 7
- INC-20260605-CE4763 (Critical, Brute Force) → escalated to manager
- INC-20260605-3EE971 (High, Firewall Drops) → investigating

New incidents created: 45
Incidents closed: 38
False positives: 4

Action items for next shift:
- Follow up on escalated brute force incident
- Monitor 192.168.5.107 for recurrence (suppressed for 7 days)
```

---

## 10. Escalation & Notifications

### 10.1 Escalation Rules

| Condition | Action | Target |
|---|---|---|
| Severity = critical AND status = open for >30 min | Email + Slack alert | SOC manager |
| Severity = high AND status = open for >2 hours | Email digest | SOC manager |
| Incident involves executive user (`*.exec`, `ceo`, `cto`) | Immediate Slack DM | Security director |
| Brute force + successful logon (compromise confirmed) | Immediate alert | L2 analyst + manager |
| >5 incidents from same IP in 1 hour | Escalate automatically | L2 analyst |

### 10.2 Notification Channels

**Currently:** None  
**Needed:**
- **Slack webhook:** Post to `#soc-alerts` channel
- **Email:** SMTP via local mail relay or SendGrid
- **Dashboard badge:** Unread escalation count in header

**Slack message format:**
```
🚨 Critical Incident — INC-20260605-CE4763
Brute Force from 192.168.211.65
User: GRIGORE.ZAICA | Alerts: 12 | Sources: AD, FortiGate
Status: OPEN for 45 minutes — requires attention!
[View in Dashboard]  [Escalate]  [Close]
```

---

## 11. Implementation Roadmap

### Phase 1 — Foundation (COMPLETE ✅)

| Task | Status | Files |
|---|---|---|
| Normalization layer (`alert._n`) | ✅ Done | `normalize.js`, `correlation-engine.js` |
| Anchor-based merge (no blob incidents) | ✅ Done | `correlation-engine.js` |
| Noise filter | ✅ Done | `noise-filter.js` |
| Entity resolution (Redis leases) | ✅ Done | `correlation-engine.js` |
| Incident creation + merge | ✅ Done | `correlation-engine.js` |
| React dashboard scaffold | ✅ Done | `src/` components |
| Timeline rollup | ✅ Done | `TimelineEvent.jsx`, `IncidentDetail.jsx` |

### Phase 2 — API Layer (COMPLETE ✅)

| Task | Status | Files |
|---|---|---|
| PATCH incident (status, notes) | ✅ Done | `server-pure.js` |
| POST suppression | ✅ Done | `server-pure.js`, `correlation-engine.js` |
| GET /health metrics | ✅ Done | `server-pure.js` |
| Basic auth | ✅ Done | `server-pure.js` |
| Redis TTL fix (30min + 24h max + 4634) | ✅ Done | `correlation-engine.js` |

### Phase 3 — Dashboard UX (CURRENT GAP)

| Task | Priority | Est. Effort |
|---|---|---|
| Landing page with KPI cards | High | 4h |
| Incident queue with inline filters | High | 6h |
| Status dropdown with workflow enforcement | High | 4h |
| Entity investigation panel (click to pivot) | High | 8h |
| "Assign to me" button | Medium | 2h |
| Analyst notes textarea with save | Medium | 2h |
| Related incidents tab | Medium | 4h |
| Entity graph visualization (D3/Cytoscape) | Medium | 8h |
| Hunt / advanced search page | Medium | 6h |
| Saved hunt playbooks | Low | 4h |

### Phase 4 — Notifications & Automation

| Task | Priority | Est. Effort |
|---|---|---|
| Slack webhook integration | High | 3h |
| Escalation rules engine | High | 6h |
| Shift handover report | Medium | 4h |
| MTTR/MTTD metrics computation | Medium | 4h |
| OpenSearch snapshot cron (script ready) | Low | 1h (add to crontab) |

### Phase 5 — Hardering & Scale

| Task | Priority | Est. Effort |
|---|---|---|
| JWT session tokens (replace Basic Auth) | Medium | 4h |
| Role-based access (analyst vs manager vs readonly) | Low | 6h |
| Audit log for all analyst actions | Medium | 4h |
| Backup verification (test restore) | Low | 2h |

---

## Appendix A: Data Model Reference

### Incident Document (OpenSearch `soc-incidents`)

```json
{
  "type": "incident",
  "incident_id": "INC-20260605-CE4763",
  "title": "Brute Force from 192.168.211.65",
  "severity": "critical",
  "severity_score": 15,
  "status": "investigating",
  "rule_type": "brute_force",
  "kill_chain_stage": "Credential Access",
  "mitre_tactic": "T1110",
  "alert_count": 12,
  "alert_ids": ["a1", "a2", "..."],
  "entities": {
    "source_ips": ["192.168.211.65"],
    "source_users": ["GRIGORE.ZAICA"],
    "ips": ["192.168.211.65", "8.8.8.8"],
    "users": ["GRIGORE.ZAICA"],
    "hosts": ["DESKTOP-ABC"],
    "urls": ["https://malicious.com"]
  },
  "sources": ["ad", "fortigate"],
  "assigned_to": "adrian.manole",
  "analyst_notes": "Confirmed brute force. Reset password.",
  "resolution": null,
  "escalation_reason": null,
  "escalated_to": null,
  "first_seen": "2026-06-05T12:02:42Z",
  "last_seen": "2026-06-05T12:17:14Z",
  "created_at": "2026-06-05T12:02:45Z",
  "updated_at": "2026-06-05T12:30:00Z",
  "investigating_at": "2026-06-05T12:15:00Z",
  "escalated_at": null,
  "closed_at": null,
  "stats": {
    "top_rules": [{"id": "100115", "description": "URL blocked", "count": 8}],
    "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 12}
  }
}
```

### Suppression Keys (Redis)

```
suppress:{rule_id}:{source_ip}   →  "1"  (TTL = configured duration)
suppress:*:{source_ip}            →  "1"  (IP-wide)
suppress:user:{username}          →  "1"  (User-wide)
```

---

> **Next step:** Pick Phase 3 items to implement. The highest impact items are:
> 1. Landing page KPI cards
> 2. Incident queue with inline status dropdown
> 3. Entity investigation panel (click entity → search)
