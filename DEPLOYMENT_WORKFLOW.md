# SOC Platform Deployment Workflow

> **Purpose:** Step-by-step instructions for deploying code changes to the production SOC platform running on `10.200.131.63`.
> **Audience:** Any AI model or human operator maintaining the platform.
> **Last updated:** 2026-06-05

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Architecture Overview](#2-architecture-overview)
3. [Pre-Deployment Checklist](#3-pre-deployment-checklist)
4. [Deployment Steps](#4-deployment-steps)
5. [Verification](#5-verification)
6. [Rollback Procedure](#6-rollback-procedure)
7. [Troubleshooting](#7-troubleshooting)
8. [File Reference](#8-file-reference)

---

## 1. Prerequisites

### 1.1 Tools Required (Windows host)

| Tool | Purpose | Where to get |
|---|---|---|
| `plink.exe` | SSH command execution | Part of PuTTY suite |
| `pscp.exe` | Secure file copy (SCP) | Part of PuTTY suite |

**PuTTY download:** https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html  
Install both `PuTTY` and `PSCP`.

### 1.2 Connection Details

```
Target IP:      10.200.131.63
Username:       wazuhadmin
Password:       fWGGuwQSf0mFaTQmfglF
SSH Host Key:   SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0
Docker Compose: /home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml
Project Source: /home/wazuhadmin/daac-soc-ui/
```

### 1.3 PuTTY Session Files (pre-configured)

Store these in `C:\temp\wazuh_audit\`:

- `plink.exe` — SSH client
- `pscp.exe` — SCP client

> **Note:** The host key fingerprint is pinned in every command. If the server is rebuilt and the key changes, the fingerprint will need updating.

---

## 2. Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                         10.200.131.63                           │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐ │
│  │ single-node  │  │   soc-redis  │  │    daac-soc-ui       │ │
│  │-wazuh.indexer│  │  (redis:7-   │  │   (Node.js 20)       │ │
│  │   (OpenSearch)│  │   alpine)    │  │                      │ │
│  │   Port 9200   │  │   Port 6379  │  │   Port 8080          │ │
│  └──────────────┘  └──────────────┘  └──────────────────────┘ │
│         ▲                                    │                  │
│         └────────────────────────────────────┘                  │
│              Docker network (single-node_default)                 │
└─────────────────────────────────────────────────────────────────┘

Inside daac-soc-ui container:
  /app/server-pure.js         → Express API server
  /app/correlation-engine.js  → Alert correlation engine
  /app/normalize.js           → Alert normalization
  /app/noise-filter.js        → Noise filtering
  /app/start.sh               → Startup script
  /app/dist/                  → React dashboard static files
  /var/soc/engine_metrics.json → Engine metrics state
  /var/soc/incident_state.json → Incident state
```

---

## 3. Pre-Deployment Checklist

Before deploying ANY change:

- [ ] Changes are saved locally and reviewed
- [ ] No syntax errors in JavaScript files (run `node --check` locally if possible)
- [ ] Understand which file(s) changed and their impact
- [ ] Know whether a Docker rebuild is needed
- [ ] Dashboard is not actively being used by analysts (or inform them of brief downtime)

### Files that require Docker rebuild

| File | Impact | Rebuild required? |
|---|---|---|
| `server-pure.js` | API server | **YES** — copied into image at build time |
| `correlation-engine.js` | Correlation engine | **YES** — copied into image at build time |
| `normalize.js` | Normalization logic | **YES** — copied into image at build time |
| `noise-filter.js` | Noise filtering | **YES** — copied into image at build time |
| `start.sh` | Startup script | **YES** — copied into image at build time |
| React source (`src/`) | Dashboard UI | **YES** — requires `npm run build` to regenerate `dist/` |
| `package.json` | Dependencies | **YES** |
| `docker-compose.yml` | Container config | **YES** — `docker compose up -d` |
| `backup.sh` | Snapshot script | **NO** — runs on host, not in container |

---

## 4. Deployment Steps

### 4.1 Step 1 — Upload Changed File(s)

Use `pscp.exe` to copy the changed file(s) from your local machine to the remote server.

**Template command (PowerShell):**

```powershell
& "$env:TEMP\wazuh_audit\pscp.exe" `
  -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  "C:\path\to\local\file.js" `
  wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/
```

**Example — deploy `correlation-engine.js`:**

```powershell
& "$env:TEMP\wazuh_audit\pscp.exe" `
  -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  "C:\Users\adrian.manole\Downloads\adrian_soc\soc_app\daac-soc-ui\correlation-engine.js" `
  wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/
```

**Deploy multiple files:**

```powershell
$files = @(
  "C:\Users\adrian.manole\Downloads\adrian_soc\soc_app\daac-soc-ui\correlation-engine.js",
  "C:\Users\adrian.manole\Downloads\adrian_soc\soc_app\daac-soc-ui\server-pure.js",
  "C:\Users\adrian.manole\Downloads\adrian_soc\soc_app\daac-soc-ui\normalize.js"
)
foreach ($f in $files) {
  & "$env:TEMP\wazuh_audit\pscp.exe" `
    -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
    -pw "fWGGuwQSf0mFaTQmfglF" `
    $f wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/
}
```

**Verify upload:**

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "ls -la /home/wazuhadmin/daac-soc-ui/"
```

---

### 4.2 Step 2 — Build Docker Image & Restart Container

**Template command:**

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose build daac-soc-ui && docker compose up -d daac-soc-ui"
```

**What happens:**
1. `docker compose build daac-soc-ui` — rebuilds the image, copying fresh files from `/home/wazuhadmin/daac-soc-ui/`
2. `docker compose up -d daac-soc-ui` — recreates the container with the new image
3. Other services (`wazuh.indexer`, `soc-redis`) remain untouched

**Expected output:**
```
Image single-node-daac-soc-ui Built
Container soc-redis Running
Container single-node-wazuh.indexer-1 Running
Container daac-soc-ui Recreate
Container daac-soc-ui Recreated
Container daac-soc-ui Starting
Container daac-soc-ui Started
```

**If Redis image changed too** (e.g., pinned version):

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose build && docker compose up -d"
```

---

### 4.3 Step 3 — Verify Container Started

Wait 5-10 seconds after container start, then check logs:

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose logs daac-soc-ui --tail 15"
```

**Healthy log indicators:**
```
daac-soc-ui  | Server running at http://0.0.0.0:8080
daac-soc-ui  | Redis connected
daac-soc-ui  | [2026-06-05T12:17:12.336Z] Done. Next poll in 3s
daac-soc-ui  | Fetched 19 alerts
daac-soc-ui  | Generated 3 incidents (from 19 active alerts)
```

**Bad indicators (investigate immediately):**
```
daac-soc-ui  | SyntaxError: ...
daac-soc-ui  | Error: Cannot find module '...'
daac-soc-ui  | Connection refused (Redis or OpenSearch)
```

---

### 4.4 Step 4 — Verify API Endpoints

Run these checks inside the container via `docker compose exec`:

**Create a test script on the remote host:**

```bash
# Save as /tmp/test_deploy.sh on the remote server
cd /home/wazuhadmin/wazuh-docker/single-node

echo "=== Health Check ==="
docker compose exec -T daac-soc-ui sh -c 'wget -qO- --header="Authorization: Basic c29jLWFkbWluOlNvY0FkbWluMjAyNiE=" http://localhost:8080/health 2>&1 | head -c 300'

echo ""
echo "=== Auth Test (no creds -> 401) ==="
docker compose exec -T daac-soc-ui sh -c 'wget -qO- http://localhost:8080/health 2>&1 | head -c 100'

echo ""
echo "=== Incident List (should return JSON) ==="
docker compose exec -T daac-soc-ui sh -c 'wget -qO- --header="Authorization: Basic c29jLWFkbWluOlNvY0FkbWluMjAyNiE=" --post-data="{}" --header="Content-Type: application/json" http://localhost:8080/api/soc-incidents/_search 2>&1 | head -c 200'
```

**Execute via SSH:**

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "bash /tmp/test_deploy.sh"
```

**Expected results:**
- Health → `{"status":"ok",...}` (HTTP 200)
- No auth → `401 Unauthorized`
- Incident list → JSON with hits (or empty but valid JSON)

---

### 4.5 Step 5 — Verify Dashboard Loads

Open browser to: `http://10.200.131.63:8080`

- Login with `soc-admin` / `SocAdmin2026!`
- Dashboard should load without 429 or 401 errors
- Incidents should populate in the list

---

## 5. Verification

### 5.1 Quick Verification Checklist

| Check | Command / Method | Expected |
|---|---|---|
| Container running | `docker compose ps` | `daac-soc-ui` state = `Up` |
| Server listening | `docker compose exec daac-soc-ui wget http://localhost:8080/health` | HTTP 200 |
| Auth working | Request without `Authorization` header | HTTP 401 |
| Engine processing | `docker compose logs --tail 10` | "Fetched X alerts, Generated Y incidents" |
| Redis connected | Health endpoint JSON | `"redis_connected": true` |
| OpenSearch reachable | Incident list query returns | Valid JSON with hits |

### 5.2 Full Verification Script

Save this as `verify_soc.sh` on the remote host:

```bash
#!/bin/bash
set -e

cd /home/wazuhadmin/wazuh-docker/single-node

echo "[1/6] Checking container status..."
docker compose ps daac-soc-ui | grep -q "Up" && echo "  ✓ Container is Up" || { echo "  ✗ Container not running"; exit 1; }

echo "[2/6] Checking server responds..."
docker compose exec -T daac-soc-ui sh -c 'wget -qO- --header="Authorization: Basic c29jLWFkbWluOlNvY0FkbWluMjAyNiE=" http://localhost:8080/health' | grep -q "status.*ok" && echo "  ✓ Health OK" || echo "  ✗ Health check failed"

echo "[3/6] Checking auth is enforced..."
docker compose exec -T daac-soc-ui sh -c 'wget -qO- http://localhost:8080/health 2>&1' | grep -q "401" && echo "  ✓ Auth enforced" || echo "  ✗ Auth not working"

echo "[4/6] Checking Redis connection..."
docker compose exec -T daac-soc-ui sh -c 'wget -qO- --header="Authorization: Basic c29jLWFkbWluOlNvY0FkbWluMjAyNiE=" http://localhost:8080/health' | grep -q "redis_connected.*true" && echo "  ✓ Redis connected" || echo "  ✗ Redis not connected"

echo "[5/6] Checking engine is processing..."
docker compose logs --tail 5 daac-soc-ui | grep -q "Fetched" && echo "  ✓ Engine active" || echo "  ⚠ No recent engine activity"

echo "[6/6] Checking OpenSearch reachable..."
docker compose exec -T daac-soc-ui sh -c 'wget -qO- --header="Authorization: Basic c29jLWFkbWluOlNvY0FkbWluMjAyNiE=" --post-data="{}" --header="Content-Type: application/json" http://localhost:8080/api/soc-incidents/_search' | grep -q "hits" && echo "  ✓ OpenSearch reachable" || echo "  ✗ OpenSearch unreachable"

echo ""
echo "=== Verification Complete ==="
```

Run it:

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "bash /tmp/verify_soc.sh"
```

---

## 6. Rollback Procedure

If a deployment breaks the platform:

### 6.1 Immediate Rollback (keep container running, revert file)

**If you know the previous working version:**

```powershell
# Restore from backup on remote host (if you made one)
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "cp /home/wazuhadmin/daac-soc-ui-backup/correlation-engine.js /home/wazuhadmin/daac-soc-ui/ && cd /home/wazuhadmin/wazuh-docker/single-node && docker compose build daac-soc-ui && docker compose up -d daac-soc-ui"
```

### 6.2 Emergency Stop (if container crashes loop)

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose stop daac-soc-ui"
```

Then fix the code and redeploy.

### 6.3 Pre-Deployment Backup (recommended)

Before every deployment, back up the current files:

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh -hostkey "SHA256:gsl0Bk3nEt9wmy3bNiPl7aumuf5O5+6/fNfFoGFERn0" `
  -pw "fWGGuwQSf0mFaTQmfglF" `
  wazuhadmin@10.200.131.63 `
  "mkdir -p /home/wazuhadmin/daac-soc-ui-backup && cp /home/wazuhadmin/daac-soc-ui/*.js /home/wazuhadmin/daac-soc-ui/*.sh /home/wazuhadmin/daac-soc-ui-backup/ && echo 'Backup done'"
```

---

## 7. Troubleshooting

### 7.1 "wget: server returned error: HTTP 401 Unauthorized"

**Cause:** Missing or wrong `Authorization` header.  
**Fix:** Use correct Base64-encoded credentials. Default: `c29jLWFkbWluOlNvY0FkbWluMjAyNiE=`

```bash
# Generate your own Base64 if credentials changed
echo -n "soc-admin:SocAdmin2026!" | base64
c29jLWFkbWluOlNvY0FkbWluMjAyNiE=
```

### 7.2 "SyntaxError: Unexpected token" in logs

**Cause:** JavaScript syntax error in uploaded file.  
**Fix:**
1. Check syntax locally: `node --check correlation-engine.js`
2. Fix the error locally
3. Re-upload and rebuild

### 7.3 "Connection refused" or "ENOTFOUND soc-redis"

**Cause:** Redis container not running or network issue.  
**Fix:**

```powershell
& "$env:TEMP\wazuh_audit\plink.exe" `
  -ssh ... `
  wazuhadmin@10.200.131.63 `
  "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose ps && docker compose logs soc-redis --tail 10"
```

If Redis is down: `docker compose up -d soc-redis`

### 7.4 "Cannot find module" error

**Cause:** Missing `node_modules` or broken `package.json`.  
**Fix:** Rebuild from scratch:

```bash
cd /home/wazuhadmin/wazuh-docker/single-node
docker compose build --no-cache daac-soc-ui
docker compose up -d daac-soc-ui
```

### 7.5 Container keeps restarting (crash loop)

**Cause:** Fatal error on startup.  
**Fix:**
1. Check logs: `docker compose logs daac-soc-ui --tail 50`
2. Find the error (SyntaxError, missing module, etc.)
3. Fix locally, re-upload, rebuild

### 7.6 Docker image build fails

**Cause:** Corrupted build cache or disk space.  
**Fix:**

```bash
cd /home/wazuhadmin/wazuh-docker/single-node
docker system prune -f
docker compose build --no-cache daac-soc-ui
docker compose up -d daac-soc-ui
```

---

## 8. File Reference

### 8.1 Local Source Files (on your machine)

```
C:\Users\adrian.manole\Downloads\adrian_soc\soc_app\daac-soc-ui\
├── server-pure.js          # Express API + auth + proxy
├── correlation-engine.js    # Alert correlation + incident creation
├── normalize.js            # Alert normalization to _n fields
├── noise-filter.js         # Noise filtering (infra IPs, CDN, etc.)
├── start.sh                # Startup script (starts server + engine)
├── backup.sh               # OpenSearch snapshot script
├── package.json            # Node dependencies
└── dist/                   # React build output (static files)
    └── index.html, *.js, *.css
```

### 8.2 Remote Files (on 10.200.131.63)

```
/home/wazuhadmin/
├── daac-soc-ui/              # Source files (uploaded here)
│   ├── server-pure.js
│   ├── correlation-engine.js
│   ├── normalize.js
│   ├── noise-filter.js
│   ├── start.sh
│   ├── backup.sh
│   ├── package.json
│   └── dist/
│
├── wazuh-docker/
│   └── single-node/
│       └── docker-compose.yml    # Container orchestration
│
└── daac-soc-ui-backup/       # Manual backups (create before deploy)
```

### 8.3 Docker Compose Services

```yaml
# Relevant services in docker-compose.yml
daac-soc-ui:
  build: ./daac-soc-ui/
  ports:
    - "8080:8080"
  depends_on:
    - single-node-wazuh.indexer-1
    - soc-redis

soc-redis:
  image: redis:7-alpine   # Pinned version
  container_name: soc-redis

single-node-wazuh.indexer-1:
  image: opensearchproject/opensearch:2.11.1
  # OpenSearch with Wazuh indices
```

### 8.4 Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `SOC_USER` | `soc-admin` | Basic auth username |
| `SOC_PASSWORD` | `SocAdmin2026!` | Basic auth password |
| `REDIS_TTL` | `1800` (30 min) | Redis lease TTL in seconds |

---

## Quick Reference Card

```
DEPLOY ONE FILE:
  pscp -hostkey SHA256:... -pw ... local.js wazuhadmin@10.200.131.63:/home/wazuhadmin/daac-soc-ui/

BUILD & RESTART:
  plink -ssh ... wazuhadmin@10.200.131.63 "cd /home/wazuhadmin/wazuh-docker/single-node && docker compose build daac-soc-ui && docker compose up -d daac-soc-ui"

CHECK LOGS:
  plink -ssh ... wazuhadmin@10.200.131.63 "cd ... && docker compose logs daac-soc-ui --tail 20"

HEALTH CHECK:
  docker compose exec -T daac-soc-ui sh -c 'wget -qO- --header="Authorization: Basic c29jLWFkbWluOlNvY0FkbWluMjAyNiE=" http://localhost:8080/health'

ROLLBACK:
  cp /home/wazuhadmin/daac-soc-ui-backup/*.js /home/wazuhadmin/daac-soc-ui/
  docker compose build daac-soc-ui && docker compose up -d daac-soc-ui
```

---

> **Remember:** Always verify after deploying. A successful build does not mean the code works correctly — check the logs, test the API, and confirm the dashboard loads.
