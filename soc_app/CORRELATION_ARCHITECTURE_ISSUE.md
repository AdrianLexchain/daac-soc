# DAAC SOC — Cross-Source Correlation Architecture Analysis

## Current State (June 4, 2026)

### What the User Sees
When clicking any incident (e.g., Exchange incident), ALL alerts inside are from the **same source**:
- Exchange incident → only Exchange alerts
- FortiGate incident → only FortiGate alerts  
- AD incident → only AD alerts

**No cross-source mixing.** A FortiGate URL block from IP `10.200.128.8` does NOT appear in the same incident as the AD logon from `10.200.128.8` for user `john.doe`, even though they share the IP and user.

---

## Root Cause: Single-Batch Correlation

### How the Engine Works (Current)

```
Every 3 seconds:
  1. Fetch alerts from last 3 seconds (batch size: 0-67 alerts)
  2. Run correlation rules ON THIS BATCH ONLY
  3. Create incidents from clusters found in this batch
  4. Save state, discard batch
```

### The Problem

Correlation rules ONLY see alerts in the **current 3-second batch**. They have **no memory** of previous batches.

| Time | Event | Batch | Result |
|------|-------|-------|--------|
| 14:00:00 | AD logon: john.doe from 10.200.128.8 | Batch A | Creates incident A (AD only) |
| 14:05:00 | FortiGate: URL block from 10.200.128.8 | Batch B | Creates incident B (FortiGate only) |
| 14:05:01 | Exchange: mail from dsiexch1 | Batch B | Adds to incident B (Exchange only) |

**Why they don't merge:**
- Batch A is processed and **discarded** at 14:00:03
- Batch B at 14:05:00 never sees the AD logon from 5 minutes ago
- The shared IP `10.200.128.8` exists in both batches but at different times
- The engine has no persistent memory across batches

---

## Why Redis Alone Doesn't Fix This

We implemented Redis entity enrichment:
- AD logon stores: `ip:10.200.128.8 → {"user": "john.doe", "host": "WS001"}`
- FortiGate alert queries Redis, enriches `data.dstuser = "john.doe"`

**But enrichment happens AFTER the incident is already built.** The correlation rules run on raw alerts, create incidents, THEN enrichment runs. The enriched user data is stored in the incident's entity list, but it doesn't cause alerts from different batches to merge.

---

## What's Needed: Persistent Incident Graph

The engine needs to **remember past incidents** and merge new alerts into existing ones when entities match.

### Current Flow (Broken for Cross-Source)

```
Batch A (14:00:00) → Rule: Entity Cluster → Incident A: AD logon
  ↓ (discarded)
Batch B (14:05:00) → Rule: Entity Cluster → Incident B: FortiGate block
  ↓ (discarded)
```

Two separate incidents. No merging.

### Required Flow (Cross-Source)

```
Batch A (14:00:00) → Rule: Entity Cluster → Incident 1: AD logon (IP=10.200.128.8, user=john.doe)
  ↓ (stored in OpenSearch with entities)
Batch B (14:05:00) → FortiGate alert (IP=10.200.128.8)
  → Query OpenSearch: "find open incidents with entity ip:10.200.128.8"
  → Found: Incident 1
  → Merge FortiGate alert INTO Incident 1
  → Incident 1 now has: AD logon + FortiGate block
```

---

## Specific Issues by Rule

### Rule 1: Entity Clustering (30-min window)
- Works within a single batch
- Needs 2+ alerts sharing an entity in the SAME batch
- Cross-source events rarely arrive in the same 3-second window
- **Result: Never cross-source**

### Rule 1b: Slow Clustering (4-hour window for same host)
- Groups alerts from same `host` entity within 4 hours
- BUT only operates on alerts in the current batch
- If host `DSIEXCH1` has alerts at 14:00 and 14:30 in different batches, they won't merge
- **Result: Only works if same host spams multiple alerts in one batch**

### Rule 5: Account Compromise (same user, different IPs)
- Only fires if the SAME user appears from DIFFERENT IPs in ONE batch
- Cross-batch user tracking doesn't exist
- **Result: Rarely fires, never cross-source**

---

## The Real Solution: Incident Deduplication & Merging

The engine needs a new architecture layer:

### 1. Persistent OpenSearch Index for Active Incidents
Store "open" incidents in a separate index or flag. Before creating a new incident:
- Search existing open incidents for matching entities
- If found: append alert to existing incident, update `last_seen`
- If not found: create new incident

### 2. Entity-Based Incident Lookup
For each alert after correlation rules:
```javascript
const entities = normalizeEntities(alert);
const existing = await searchOpenIncidents({
  bool: {
    should: [
      { term: { 'entities.ips': entities.ips[0] } },
      { term: { 'entities.users': entities.users[0] } },
      { term: { 'entities.hosts': entities.hosts[0] } }
    ]
  }
});
if (existing) {
  await updateIncident(existing._id, { 
    $addToSet: { alert_ids: alert._id },
    $set: { last_seen: alert._source.timestamp }
  });
} else {
  await createIncident(newIncident);
}
```

### 3. Time Window for Merging
Only merge into incidents where `last_seen` is within 4 hours. Older incidents are "closed" and won't accept new alerts.

### 4. Source Mixing Enforcement
An incident is only valuable if it has `sources.length >= 2` (multiple sources). Single-source incidents are suppressed or marked as "noisy."

---

## What Works Right Now

1. **Source detection** — AD/Exchange/Checkpoint/FortiGate are correctly identified
2. **Redis enrichment** — AD logon bindings stored, FortiGate alerts enriched with user
3. **3-second streaming** — Near real-time processing
4. **Single-source incidents** — Each source creates its own incidents correctly

## What Does NOT Work

1. **Cross-source incident merging** — Alerts from different batches never meet
2. **Cross-source entity linking** — IP from AD and IP from FortiGate don't merge into one incident
3. **Time-spanning correlation** — Events 30 min apart can't correlate
4. **Account compromise across sources** — User from AD + same user from FortiGate not linked

---

## Recommended Next Steps

### Phase A: Incident Merging (Critical)
Rewrite `upsertIncidents()` to search existing open incidents by entity match before creating new ones.

### Phase B: Incident Lifecycle
Add `status: open|closed` to incidents. Close incidents after 4 hours of inactivity. Only merge into `open` incidents.

### Phase C: Cross-Source Rules
Add rules specifically designed for cross-source scenarios:
- "User seen in AD logon + FortiGate block"
- "IP seen in Checkpoint drop + Exchange auth"
- "Host in syscheck change + lateral movement attempt"

---

## Summary

The current architecture processes alerts in isolated 3-second batches and discards them. Cross-source correlation requires **persistent incident storage with entity-based lookup and merging**. Redis helps with entity enrichment but cannot merge across time without persistent incident state.

**Status:** Single-source correlation works. Cross-source correlation is architecturally blocked.
