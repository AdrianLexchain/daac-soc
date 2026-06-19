#!/bin/bash
COMPOSE_FILE="/home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml"

# Backup first
cp "$COMPOSE_FILE" "${COMPOSE_FILE}.backup"

# Construct the services block to append before the "volumes:" line
cat > /tmp/compose_addition.yml << 'ENDBLOCK'
  soc-redis:
    image: redis:alpine
    container_name: soc-redis
    restart: always
    ports:
      - "6379:6379"

  daac-soc-ui:
    build:
      context: /home/wazuhadmin/daac-soc-ui
      dockerfile: Dockerfile
    container_name: daac-soc-ui
    restart: always
    ports:
      - "8080:8080"
    volumes:
      - /var/soc:/var/soc
    depends_on:
      - wazuh.indexer
      - soc-redis
    links:
      - wazuh.indexer:single-node-wazuh.indexer-1
      - soc-redis:soc-redis
ENDBLOCK

# Insert the additions right before "volumes:"
# We match the volumes line and insert compose_addition.yml above it
sed -i '/^volumes:/e cat /tmp/compose_addition.yml' "$COMPOSE_FILE"

echo "=== Updated single-node/docker-compose.yml ==="
tail -35 "$COMPOSE_FILE"
