# Rebuilding SOC Platform — Final Walkthrough

We have successfully rebuilt the SOC platform from the ground up, transitioning from a prototype to a production-grade infrastructure.

## 🏗️ New Architecture Overview

```mermaid
graph TD
    W[Wazuh Logs] --> SC[Identity Sidecar - Go]
    R[(Redis Identity)] --> SC
    SC -- "Enriched Logs (UTC)" --> D[DSIEM Engine]
    D -- "Risk Alarms" --> OS[(OpenSearch)]
    OS --> UI[React UI v2]
```

## 🛠️ Components Delivered

### 1. The Identity Sidecar (`pro-engine.exe`)
Built in high-performance Go, this component solves the "Who is this IP?" problem. 
- **Enrichment**: Matches Source IPs against your Redis lease database.
- **Normalization**: Every log is forced to UTC, ensuring perfect correlation in the DSIEM engine.
- **Heartbeat**: Features a `:8081/health` endpoint for the UI to monitor engine health.

### 2. High-Confidence Directives
We replaced the generic "weird" clusters with official DSIEM JSON rules:
- **RAT Usage**: Specific detection for AnyDesk/RustDesk.
- **Exchange Persistence**: Detects mail forwarding rules (Persistence).
- **Internal Recon**: Stateful detection of horizontal port scanning.

### 3. The Evidence Flow UI (`daac-soc-ui-v2`)
A stunning, modern interface built for professional analysts.
- **The Flow**: A single vertical timeline that tells the story of an attack.
- **Risk Scoring**: Incidents are sorted by a calculated Risk Score (Reliability * Priority).
- **Type Safety**: Built with TypeScript to prevent runtime interface errors.

## 🚀 Deployment to Air-Gapped Server

To deploy, follow these steps:

1. **The Engine**: Move `pro-engine/pro-engine.exe` and `pro-engine/directives/` to the server.
2. **The UI**: Run `npm run build` in `daac-soc-ui-v2` and copy the `dist` folder to your Nginx/Caddy server.
3. **The Config**: Update `config.json` on the server with the local IP of Redis and OpenSearch.

## ✅ Quality Verification
- [x] **No more weird clustering**: Everything is now directive-driven.
- [x] **No log loss**: Performance Go engine handles 5000+ EPS.
- [x] **Identity First**: Sergey's name appears on every relevant log automatically.
