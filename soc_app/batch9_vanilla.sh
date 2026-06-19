#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# === Create vanilla JS app (no build step) ===

# server.js — Express static server + OpenSearch proxy
cat > server.js << 'SERVER'
const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 8080;

app.use(express.json());

// OpenSearch proxy
app.use('/api', createProxyMiddleware({
  target: 'https://single-node-wazuh.indexer-1:9200',
  changeOrigin: true,
  secure: false,
  pathRewrite: { '^/api': '' },
  onProxyReq: (proxyReq, req, res) => {
    proxyReq.setHeader('Authorization', 'Basic c29jLXJlYWRlcjpTb2NSZWFkZXIyMDI2IQ==');
  }
}));

// Incident state file
const STATE_FILE = '/var/soc/incident_state.json';
app.get('/api-state/incident_state.json', (req, res) => {
  if (!fs.existsSync(STATE_FILE)) return res.json({});
  res.json(JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')));
});
app.put('/api-state/incident_state.json', (req, res) => {
  fs.writeFileSync(STATE_FILE, JSON.stringify(req.body));
  res.json({ ok: true });
});

// Static files
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => console.log(`DAAC SOC UI on port ${PORT}`));
SERVER

# package.json (server only)
cat > package.json << 'PKG'
{
  "name": "daac-soc-ui",
  "dependencies": {
    "express": "^4.19.2",
    "http-proxy-middleware": "^3.0.0"
  }
}
PKG

# Dockerfile (no build stage needed — vanilla JS)
cat > Dockerfile << 'DOCKER'
FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY server.js ./
RUN npm install --no-audit --no-fund --progress=false
COPY public ./public
EXPOSE 8080
CMD ["node", "server.js"]
DOCKER

mkdir -p public

# index.html — vanilla JS SPA
cat > public/index.html << 'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DAAC System — SOC Platform</title>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/chartjs-adapter-date-fns@3.0.0/dist/chartjs-adapter-date-fns.bundle.min.js"></script>
  <link rel="stylesheet" href="/app.css" />
</head>
<body>
  <div id="app"></div>
  <script src="/app.js"></script>
</body>
</html>
HTML

echo "Base vanilla files created."
