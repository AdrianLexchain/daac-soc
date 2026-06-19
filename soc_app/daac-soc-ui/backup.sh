#!/bin/sh
# Daily OpenSearch snapshot for soc-incidents index
# Run via host cron: 0 3 * * * /home/wazuhadmin/daac-soc-ui/backup.sh

REPO_NAME="soc_backup"
SNAPSHOT_NAME="snapshot_$(date +%Y-%m-%d-%H%M%S)"
INDEX="soc-incidents"
OS_HOST="https://single-node-wazuh.indexer-1:9200"
AUTH="-u soc-writer:SocWriter2026!"

# Ensure snapshot repo exists (using shared filesystem path)
curl -k -s -X PUT "$OS_HOST/_snapshot/$REPO_NAME" $AUTH \
  -H 'Content-Type: application/json' \
  -d "{\"type\":\"fs\",\"settings\":{\"location\":\"/usr/share/opensearch/snapshots/$REPO_NAME\",\"compress\":true}}" > /dev/null 2>&1

# Create snapshot
curl -k -s -X PUT "$OS_HOST/_snapshot/$REPO_NAME/$SNAPSHOT_NAME" $AUTH \
  -H 'Content-Type: application/json' \
  -d "{\"indices\":\"$INDEX\",\"ignore_unavailable\":true,\"include_global_state\":false}"

echo "[$(date -Iseconds)] Snapshot $SNAPSHOT_NAME created for $INDEX"
