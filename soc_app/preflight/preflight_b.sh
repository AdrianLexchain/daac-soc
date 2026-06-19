#!/bin/bash
# Pre-flight B: Create soc-reader read-only account in OpenSearch
set -e

ADMIN="admin:SecretPassword"
INDEXER="single-node-wazuh.indexer-1"

echo "==> Creating soc_readonly role..."
docker exec "$INDEXER" curl -sk -u "$ADMIN" \
  -X PUT "https://localhost:9200/_plugins/_security/api/roles/soc_readonly" \
  -H "Content-Type: application/json" \
  -d '{
    "cluster_permissions": ["cluster:monitor/main", "cluster:monitor/health"],
    "index_permissions": [{
      "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"],
      "allowed_actions": ["read", "indices:data/read/search", "indices:data/read/msearch", "indices:admin/mappings/get"]
    }]
  }'
echo

echo "==> Creating soc-reader user..."
docker exec "$INDEXER" curl -sk -u "$ADMIN" \
  -X PUT "https://localhost:9200/_plugins/_security/api/internalusers/soc-reader" \
  -H "Content-Type: application/json" \
  -d '{"password": "SocReader2026!", "backend_roles": [], "attributes": {}}'
echo

echo "==> Mapping soc-reader to soc_readonly role..."
docker exec "$INDEXER" curl -sk -u "$ADMIN" \
  -X PUT "https://localhost:9200/_plugins/_security/api/rolesmapping/soc_readonly" \
  -H "Content-Type: application/json" \
  -d '{"users": ["soc-reader"]}'
echo

echo "==> Verifying soc-reader access..."
docker exec "$INDEXER" curl -sk -u soc-reader:SocReader2026! \
  "https://localhost:9200/wazuh-alerts-*/_count"
echo
echo "==> Pre-flight B complete."
