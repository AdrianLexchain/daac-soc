#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# Create a simple Node.js static server + API proxy
cat > server.js << 'SERVER'
const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 8080;

app.use(express.json());

// OpenSearch API proxy (read-only)
app.use('/api', createProxyMiddleware({
  target: 'https://single-node-wazuh.indexer-1:9200',
  changeOrigin: true,
  secure: false,
  pathRewrite: { '^/api': '' },
  onProxyReq: (proxyReq, req, res) => {
    proxyReq.setHeader('Authorization', 'Basic c29jLXJlYWRlcjpTb2NSZWFkZXIyMDI2IQ==');
  }
}));

// Incident state file API
const STATE_FILE = '/var/soc/incident_state.json';
app.get('/api-state/incident_state.json', (req, res) => {
  if (!fs.existsSync(STATE_FILE)) return res.json({});
  res.json(JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')));
});
app.put('/api-state/incident_state.json', (req, res) => {
  fs.writeFileSync(STATE_FILE, JSON.stringify(req.body));
  res.json({ ok: true });
});

// Static files (React SPA)
app.use(express.static(path.join(__dirname, 'dist')));
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'dist', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`DAAC SOC UI running on port ${PORT}`);
});
SERVER

# Create package.json for server dependencies
cat > package-server.json << 'PKG'
{
  "name": "daac-soc-ui-server",
  "dependencies": {
    "express": "^4.19.2",
    "http-proxy-middleware": "^3.0.0"
  }
}
PKG

# Update Dockerfile to use node:20-alpine for everything
cat > Dockerfile << 'DOCKER'
FROM node:20-alpine AS builder
WORKDIR /app
COPY package.json vite.config.js index.html ./
COPY src ./src
RUN npm install && npm run build

FROM node:20-alpine
WORKDIR /app
COPY --from=builder /app/dist ./dist
COPY server.js ./server.js
COPY package-server.json ./package.json
RUN npm install
EXPOSE 8080
CMD ["node", "server.js"]
DOCKER

# Clean and rebuild
docker builder prune -f 2>/dev/null || true
docker rm -f daac-soc-ui 2>/dev/null || true
docker rmi -f daac-soc-ui:latest 2>/dev/null || true

docker build --no-cache -t daac-soc-ui:latest .

docker run -d \
  --name daac-soc-ui \
  --network single-node_default \
  -p 8080:8080 \
  -v /var/soc:/var/soc \
  --restart unless-stopped \
  daac-soc-ui:latest

echo "==> Container status:"
docker ps | grep daac-soc-ui

echo "==> Logs:"
sleep 2
docker logs --tail 20 daac-soc-ui

echo "Batch 8 done"
