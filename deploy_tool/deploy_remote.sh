#!/bin/bash
set -eu

COMPOSE_DIR="/home/wazuhadmin/wazuh-docker/single-node"
PRO_DIR="/home/wazuhadmin/pro-engine"
DEPLOY_DIR="/home/wazuhadmin/deploy"

echo "=== Step 0: Load bundled base images (if present) ==="
for f in /home/wazuhadmin/offline-bundle/images/*.tar; do
  [ -f "$f" ] || continue
  echo "loading $f ..."
  docker load -i "$f" || true
done

echo "=== Step 1: Build pro-engine image ==="
cd "$PRO_DIR"
docker build -f Dockerfile -t pro-engine:latest .

echo "=== Step 2: Build alarm-shipper image (uses cached node:20-alpine) ==="
docker build -f alarm-shipper/Dockerfile -t alarm-shipper:latest alarm-shipper/

echo "=== Step 3: Ensure DSIEM image exists ==="
if ! docker image inspect dsiem:latest >/dev/null 2>&1; then
  docker build -f Dockerfile.dsiem -t dsiem:latest .
fi

echo "=== Step 4: Update docker-compose.yml ==="
python3 "$DEPLOY_DIR/add_pro_engine.py"

echo "=== Step 5: Stop abandoned v2 UI ==="
cd "$COMPOSE_DIR"
docker compose stop pro-ui-host-v2 2>/dev/null || true
docker compose rm -f pro-ui-host-v2 2>/dev/null || true

echo "=== Step 6: Rebuild daac-soc-ui ==="
docker compose build daac-soc-ui

echo "=== Step 7: Start stack (no internet required) ==="
docker compose up -d dsiem alarm-shipper pro-engine daac-soc-ui

echo "=== Step 8: Wait for services ==="
sleep 12
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'

echo "=== Step 9: Health checks ==="
curl -sf http://localhost:8081/health && echo " pro-engine OK" || echo " pro-engine FAIL"
curl -sf http://localhost:8082/health && echo " alarm-shipper OK" || echo " alarm-shipper FAIL"
docker exec dsiem wget -qO- http://localhost:8080/server-status 2>/dev/null && echo " dsiem OK" || echo " dsiem FAIL"
curl -sf -u soc-admin:SocAdmin2026! http://localhost:8080/health | head -c 500; echo

echo "=== Deploy complete ==="
