#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# Try different nginx tag
docker pull nginx:1.25-alpine || docker pull nginx:stable-alpine || docker pull nginx:1.25

# Update Dockerfile to use a working nginx tag
sed -i 's/FROM nginx:alpine/FROM nginx:1.25-alpine/' Dockerfile || sed -i 's/FROM nginx:alpine/FROM nginx:stable-alpine/' Dockerfile || true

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

echo "==> Verification:"
sleep 3
curl -s -o /dev/null -w "auth required: %{http_code}\n" http://localhost:8080
curl -s -o /dev/null -w "auth ok: %{http_code}\n" -u analyst1:analyst1 http://localhost:8080

echo "Retry 2 done"
