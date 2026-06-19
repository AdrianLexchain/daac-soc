#!/bin/bash
set -eu

sed -i 's/\r$//' /home/wazuhadmin/deploy/deploy_remote.sh /home/wazuhadmin/deploy/add_pro_engine.py

echo "=== Load Docker images from bundle ==="
for f in /home/wazuhadmin/offline-bundle/images/*.tar; do
  [ -f "$f" ] || continue
  echo "loading $f ..."
  docker load -i "$f"
done

echo "=== Extract pro-engine ==="
cd /home/wazuhadmin/pro-engine
tar -xzf /home/wazuhadmin/offline-bundle/pro-engine-deploy.tar.gz
chmod +x pro-engine-linux dsiem scripts/dsiem-start.sh
sed -i 's/\r$//' scripts/dsiem-start.sh 2>/dev/null || true

echo "=== Extract dashboard ==="
cd /home/wazuhadmin/daac-soc-ui
tar -xzf /home/wazuhadmin/offline-bundle/daac-soc-ui-deploy.tar.gz

bash /home/wazuhadmin/deploy/deploy_remote.sh
