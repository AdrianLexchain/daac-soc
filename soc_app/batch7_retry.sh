#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# Clean up any partial builds
docker builder prune -f 2>/dev/null || true
docker rm -f daac-soc-ui 2>/dev/null || true
docker rmi -f daac-soc-ui:latest 2>/dev/null || true

# Pull base images explicitly
docker pull node:20-alpine
docker pull nginx:alpine

# Build with no cache
docker build --no-cache -t daac-soc-ui:latest .

# Run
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
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8080 || true
echo " (expect 401 for unauthenticated)"

echo "==> Auth check:"
curl -s -o /dev/null -w "%{http_code}\n" -u analyst1:analyst1 http://localhost:8080 || true
echo " (expect 200)"

echo "Batch 7 retry done"
EOF
