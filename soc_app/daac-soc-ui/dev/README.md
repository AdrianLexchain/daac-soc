# SOC Platform — Local Development Environment

## Goal
Work from home on the SOC UI without remote access to the air-gapped Ubuntu server.
This dev stack simulates the Wazuh → OpenSearch → Correlation Engine → UI data flow using mock alerts.

---

## Production Data Architecture (Reverse-Engineered)

```
Wazuh Agents (FortiGate, Windows DC, Exchange, etc.)
    ↓
Wazuh Manager → decodes logs, applies rules
    ↓
OpenSearch (indices: wazuh-alerts-4.x-YYYY.MM.DD)
    ↓
Correlation Engine (Node.js) polls every 3s
    ↓
OpenSearch (index: soc-incidents)
    ↓
React Dashboard (via server-pure.js proxy)
```

### Key Indices

| Index | Purpose |
|-------|---------|
| `wazuh-alerts-4.x-YYYY.MM.DD` | Raw decoded alerts from all agents |
| `soc-incidents` | Correlated incidents built by the engine |

### Alert Document Structure (`wazuh-alerts-*`)

```json
{
  "_source": {
    "agent": { "name": "DSI-DC1", "id": "001" },
    "manager": { "name": "wazuh.manager" },
    "data": {
      "srcip": "192.168.0.10",
      "dstip": "185.220.101.42",
      "srcport": "50990",
      "dstport": "443",
      "hostname": "malware-c2.ru",
      "url": "https://malware-c2.ru/payload",
      "user": "STANISLAV.MIHALACHI",
      "action": "blocked",
      "cat": "99",
      "catdesc": "Potentially Unwanted Program",
      "win": {
        "eventdata": {
          "IpAddress": "10.0.0.5",
          "TargetUserName": "admin",
          "LogonType": "3",
          "SubStatus": "0xc000006d"
        },
        "system": {
          "eventID": "4625",
          "computer": "DSI-DC1.daac.local"
        }
      }
    },
    "rule": {
      "id": "100114",
      "description": "FortiGate: URL blocked — denied category in policy.",
      "level": 6,
      "firedtimes": 400,
      "groups": ["local", "syslog"],
      "mitre": {
        "technique": ["Web Protocols"],
        "id": ["T1071.001"],
        "tactic": ["Command and Control"]
      }
    },
    "decoder": { "name": "fortigate-firewall-v6" },
    "full_log": "<original raw log line>",
    "input": { "type": "log" },
    "@timestamp": "2026-04-08T00:27:31.409Z",
    "location": "192.168.200.25",
    "id": "1775608051.152851",
    "timestamp": "2026-04-08T00:27:31.409+0000"
  }
}
```

### Alert Types in Production

| Source | Decoder | Rule ID | Example Description |
|--------|---------|---------|---------------------|
| FortiGate | `fortigate-firewall-v6` | `100114` | URL blocked — denied category |
| FortiGate | `fortigate-firewall-v6` | `100113` | Intrusion prevention detected |
| Windows DC | `json` | `60204` | Windows: Logon success (4624) |
| Windows DC | `json` | `60205` | Windows: Logon failure (4625) |
| Windows DC | `json` | `60208` | Windows: Privilege use (4672) |
| Checkpoint | `checkpoint-firewall` | `100101` | Checkpoint: Packet dropped |
| Wazuh FIM | `syscheck_integrity_changed` | `550` | File integrity modified |

### Incident Document Structure (`soc-incidents`)

```json
{
  "_source": {
    "title": "Multi-source correlation: 192.168.5.107",
    "severity": "low",
    "status": "new",
    "alert_ids": ["LXp9ap0BJHDY1mpuSZWN", "..."],
    "entities": {
      "ips": ["192.168.5.107", "44.192.202.104"],
      "users": ["TATIANA.DIMITROVA"],
      "hosts": [],
      "urls": ["https://44.192.202.104/"]
    },
    "sources": ["fortigate"],
    "first_seen": "2026-06-04T12:08:06.730Z",
    "last_seen": "2026-06-04T15:47:59.829Z",
    "created_at": "2026-06-04T15:57:07.015Z",
    "updated_at": "2026-06-04T15:57:25.083Z",
    "stats": {
      "top_rules": [
        { "count": 30, "description": "FortiGate: URL blocked...", "id": "100114" }
      ],
      "severity_breakdown": {
        "critical": 0, "high": 0, "medium": 0, "low": 30
      }
    }
  }
}
```

---

## Local Dev Setup

### Prerequisites
- Docker + Docker Compose
- Node.js 20+ and npm
- Git (to copy code from work PC)

### 1. Start the Data Layer

```bash
cd dev/
docker-compose up -d
```

This starts:
- **OpenSearch** on `localhost:9200` (no auth, no TLS)
- **Redis** on `localhost:6379`

Wait ~30s for OpenSearch to become healthy:
```bash
curl http://localhost:9200/_cluster/health
```

### 2. Seed Mock Alerts

```bash
node dev/seed.js
```

This generates:
- 200+ FortiGate URL-block alerts
- 50+ Windows failed logon (4625) events
- 30+ Windows successful logon (4624) events
- 20+ Intrusion prevention alerts
- 10+ File integrity alerts

All pushed into `wazuh-alerts-4.x-2026.06.09` (or today's date).

### 3. Start the Correlation Engine

```bash
# In one terminal
node correlation-engine.js
```

It will:
- Poll OpenSearch every 3 seconds
- Run deduplication + correlation rules
- Write incidents to `soc-incidents`
- Bind entities in Redis with 30-min TTL

### 4. Start the API Server

```bash
# In another terminal
node server-pure.js
```

Or with env vars for dev:
```bash
OPENSEARCH_HOST=localhost OPENSEARCH_PORT=9200 \
  OPENSEARCH_AUTH=Basic YWRtaW46YWRtaW4= \
  REDIS_URL=redis://localhost:6379 \
  node server-pure.js
```

### 5. Start the Frontend (dev mode)

```bash
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

The frontend proxies API calls to `http://localhost:8080` (the server).

---

## Environment Variables

Both `server-pure.js` and `correlation-engine.js` now support env-based config:

| Variable | Default (Production) | Dev Override |
|----------|----------------------|--------------|
| `OPENSEARCH_HOST` | `single-node-wazuh.indexer-1` | `localhost` |
| `OPENSEARCH_PORT` | `9200` | `9200` |
| `OPENSEARCH_AUTH` | `Basic c29jLXJlYWRlcjpTb2NSZWFkZXIyMDI2IQ==` | `Basic YWRtaW46YWRtaW4=` |
| `OPENSEARCH_WRITER_AUTH` | `Basic c29jLXdyaXRlcjpTb2NXcml0ZXIyMDI2IQ==` | `Basic YWRtaW46YWRtaW4=` |
| `REDIS_URL` | `redis://soc-redis:6379` | `redis://localhost:6379` |
| `POLL_INTERVAL_MS` | `3000` | `3000` |
| `SLIDING_WINDOW_MIN` | `240` | `240` |

---

## Workflow: Home → Office

1. **At home:** Develop and test changes against the local dev stack
2. **Build for production:** `npm run build`
3. **Bring to office:** Copy the updated `dist/` folder and modified `.js` files to the work PC (USB, email, etc.)
4. **On the work PC:**
   ```powershell
   # Copy dist/ to the project folder
   # Then deploy via SSH to the Ubuntu server:
   pscp -r dist/ wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/
   plink -ssh wazuhadmin@10.200.131.63 "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose build --no-cache daac-soc-ui && docker compose up -d daac-soc-ui"
   ```

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| OpenSearch won't start | Increase Docker RAM limit to 4GB+ |
| `MODULE_NOT_FOUND` for redis | Run `npm install` locally |
| Correlation engine can't connect | Wait 30s after `docker-compose up`, check `curl http://localhost:9200` |
| Dashboard shows no incidents | Run `node dev/seed.js` first, then start correlation engine |
| `RangeError: Invalid time value` | This is the bug you're fixing — ensure `safeFormat` helpers are in all components |

---

## File Checklist for Office Deployment

When you copy changes back to the office, these are the files that affect the runtime:

| File | Must Deploy? | Notes |
|------|-------------|-------|
| `dist/` | **Yes** | Compiled frontend — always rebuild with `npm run build` |
| `server-pure.js` | Only if changed | Backend API server |
| `correlation-engine.js` | Only if changed | Correlation logic |
| `normalize.js` | Only if changed | Alert normalization |
| `noise-filter.js` | Only if changed | Noise filtering rules |
| `node_modules/` | **No** | Already in Docker image |
