#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# Fix App.jsx to wrap with IncidentStateProvider
cat > src/App.jsx << 'EOF'
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import { useState, useEffect } from 'react'
import TopNav from './components/layout/TopNav'
import Dashboard from './views/Dashboard'
import IncidentDetail from './views/IncidentDetail'
import EntityInvestigation from './views/EntityInvestigation'
import Sources from './views/Sources'
import Rules from './views/Rules'
import Investigate from './views/Investigate'
import { IncidentStateProvider } from './hooks/useIncidentState'
import './styles/tokens.css'
import './App.css'

export default function App() {
  const [alertCounts, setAlertCounts] = useState(null)

  useEffect(() => {
    const refresh = () => {
      fetch('/api/wazuh-alerts-*/_search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          size: 0,
          query: { range: { timestamp: { gte: 'now-24h' } } },
          aggs: {
            by_severity: {
              range: {
                field: 'rule.level',
                ranges: [
                  { key: 'low', from: 1, to: 7 },
                  { key: 'medium', from: 7, to: 11 },
                  { key: 'high', from: 11, to: 15 },
                  { key: 'critical', from: 15 }
                ]
              }
            }
          }
        })
      })
      .then(r => r.json())
      .then(data => {
        const buckets = data.aggregations?.by_severity?.buckets || []
        setAlertCounts(Object.fromEntries(buckets.map(b => [b.key, b.doc_count])))
      })
      .catch(() => setAlertCounts({}))
    }
    refresh()
    const interval = setInterval(refresh, 60_000)
    return () => clearInterval(interval)
  }, [])

  return (
    <IncidentStateProvider>
      <BrowserRouter>
        <div className="app">
          <TopNav alertCounts={alertCounts} />
          <main className="app-main">
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/incident/:id" element={<IncidentDetail />} />
              <Route path="/entity/:type/:value" element={<EntityInvestigation />} />
              <Route path="/sources" element={<Sources />} />
              <Route path="/rules" element={<Rules />} />
              <Route path="/investigate" element={<Investigate />} />
            </Routes>
          </main>
        </div>
      </BrowserRouter>
    </IncidentStateProvider>
  )
}
EOF

# Multi-stage Dockerfile (builds React inside Docker, no Node.js on host needed)
cat > Dockerfile << 'EOF'
FROM node:20-alpine AS builder
WORKDIR /app
COPY package.json vite.config.js index.html ./
COPY src ./src
RUN npm install && npm run build

FROM nginx:alpine
COPY --from=builder /app/dist/ /usr/share/nginx/html/
COPY nginx.conf /etc/nginx/nginx.conf
COPY htpasswd /etc/nginx/.htpasswd
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]
EOF

# nginx.conf
cat > nginx.conf << 'EOF'
worker_processes auto;
events { worker_connections 1024; }
http {
  include /etc/nginx/mime.types;
  default_type application/octet-stream;
  gzip on;
  gzip_types text/plain text/css application/javascript application/json;

  server {
    listen 8080;
    server_name _;

    auth_basic "DAAC System SOC Platform";
    auth_basic_user_file /etc/nginx/.htpasswd;

    root /usr/share/nginx/html;
    index index.html;

    location / {
      try_files $uri $uri/ /index.html;
    }

    location /api/ {
      rewrite ^/api/(.*) /$1 break;
      proxy_pass https://single-node-wazuh.indexer-1:9200;
      proxy_ssl_verify off;
      proxy_ssl_server_name on;
      proxy_set_header Authorization "Basic c29jLXJlYWRlcjpTb2NSZWFkZXIyMDI2IQ==";
      proxy_set_header Content-Type "application/json";
      add_header Access-Control-Allow-Origin *;
      add_header Access-Control-Allow-Methods "GET, POST, OPTIONS";
      add_header Access-Control-Allow-Headers "Content-Type, Authorization";
      if ($request_method = OPTIONS) { return 204; }
    }

    location /api-state/ {
      alias /var/soc/;
      dav_methods PUT;
      dav_access user:rw group:rw all:r;
      add_header Access-Control-Allow-Origin *;
      add_header Access-Control-Allow-Methods "GET, PUT, OPTIONS";
      add_header Access-Control-Allow-Headers "Content-Type";
      if ($request_method = OPTIONS) { return 204; }
    }
  }
}
EOF

# htpasswd (analyst1 / analyst1)
cat > htpasswd << 'EOF'
analyst1:$apr1$H6uskkk7$IgXLP6ewTrsuBkTrqE8wj/
EOF

# Remove old container if exists
docker rm -f daac-soc-ui 2>/dev/null || true

# Build the Docker image
docker build -t daac-soc-ui:latest .

# Run the container
docker run -d \
  --name daac-soc-ui \
  --network single-node_default \
  -p 8080:8080 \
  -v /var/soc:/var/soc \
  --restart unless-stopped \
  daac-soc-ui:latest

echo "==> Container status:"
docker ps | grep daac-soc-ui

echo "==> Quick verification:"
sleep 3
curl -s -o /dev/null -w "%{http_code}" http://localhost:8080 || true
echo " (expect 401 for unauthenticated)"

echo "Batch 7 done"
EOF
