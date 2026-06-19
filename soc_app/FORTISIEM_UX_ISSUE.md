# FortiSIEM UX & Logic Analysis: The "Blob" Incident Issue

## 🚨 The Problem (Why the UX feels broken)
When clicking a correlated incident, the analyst is bombarded with a massive wall of **hundreds of unrelated entities** (IPs, users, URLs) and a timeline of **732+ raw alerts**. 

This is not a clean, actionable security incident — it is a **unusable "data blob"** that confuses the analyst instead of helping them investigate.

---

## 🔍 Root Causes of the "Blob" Incident

### 1. The "Snowball" Entity Matching Logic (The Core Bug)
Our current active incident merging logic is **too loose**. It matches on **ANY** entity shared with an existing open incident:
```javascript
// Current logic:
// If an incoming alert shares ANY IP, Host, or User with an open incident, merge it.
```
This causes a cascading chain reaction over a 4-hour window:
1. **AD Logon:** `User A` logs onto Workstation `10.200.128.8` (creates incident).
2. **FortiGate Block:** Workstation `10.200.128.8` accesses a Google CDN IP (`172.217.171.174`). This alert shares the IP `10.200.128.8`, so it merges into the incident. The incident now has the Google IP in its entity list.
3. **Unrelated Traffic:** Later, a completely different workstation (`10.200.128.9`) connects to that same Google CDN IP. Because the Google IP is in the incident's entity list, this new workstation's alerts are merged too!
4. **Result:** Within an hour, half the network's alerts and unrelated users (e.g., `VEACESLAV.BESCHIER`, `LILIA.BURAC`, etc.) are sucked into a single, massive incident.

### 2. Lack of "Primary" vs. "Secondary" Entities
We extract every single IP, host, and URL found in an alert and treat them as equal "Affected Entities". 
- A transient external tracking IP (`34.141.162.59` or `hola.org`) is displayed with the same visual weight as the compromised Domain Controller or the target username.

### 3. Timeline Flooding
Displaying 700+ individual timeline events in a flat scroll defeats the purpose of correlation. It forces the analyst to scroll through thousands of identical URL blocks or firewall drops.

---

## 🛡️ The Industry-Standard (FortiSIEM) Solution

To achieve a true **FortiSIEM experience**, we need to redesign the correlation logic and the UI:

### 1. Anchor-Based Merging (No more Snowballs)
Instead of matching any entity, an incident must be anchored to a **Primary Entity pair** (e.g., `Host` + `User` or `Attacker IP`). 
- Alerts are only merged if they match the **Primary Attacker IP** or the **Primary Compromised Host**.
- External destination IPs, CDNs, and resolved tracking domains are stored as **Metadata** but *never* used as merging keys.

### 2. Strict Noise Exclusion for Entities
We must heavily filter out common external domains, CDNs, and system noise from the entity resolution list:
- **Domains to ignore:** `*.google.com`, `*.teamviewer.com`, `*.anydesk.com`, `*.yellowblue.io`, `*.hola.org`, `*.sentry.io`.
- These are background noise and should never be displayed as critical "Affected Entities".

### 3. Entity Summarization in UI
Instead of rendering 100+ separate pills, the UI should group and summarize them:
- **Users:** Display the primary user. Collapse others: `+12 others (click to view)`.
- **IPs:** Group by Internal Subnets and External Dest IPs. Collapse CDN/External targets: `150 destination IPs (mostly CDNs)`.

### 4. Grouped / Rolled-Up Timeline
Instead of 732 alerts, group sequential identical alerts into a single timeline card with a count (e.g., "732 URL Blocks from FortiGate during 14:57 - 19:06") and make it expandable.

---

## 📝 Planned Remediation Strategy (For Tomorrow)

### Step 1: Restrict `upsertIncidents` Merging
Modify the OpenSearch lookup in `correlation-engine.js` so it only merges if the **Primary Attacker/Source** matches. Do not match on destination IPs or helper domains.

### Step 2: Implement Domain Wildcard Noise Filter
Update `entities.js` to discard common CDNs, telemetry URLs, and proxy helpers from the incident's entity lists entirely.

### Step 3: UI Grouping Overhaul
Update `IncidentDetail.jsx` to:
- Paginate or truncate the "Affected Entities" panel (e.g., show top 10, hide the rest under an expandable drawer).
- Group adjacent timeline logs so that repeating events take up exactly 1 line instead of 500.
