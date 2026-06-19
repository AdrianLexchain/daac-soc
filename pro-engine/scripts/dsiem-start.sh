#!/bin/bash
# DSIEM startup for DAAC SOC (offline / air-gapped server)
set -e

ES_ADDR="${ES_ADDR:-http://localhost:9200}"
ES_USER="${ES_USER:-}"
ES_PASS="${ES_PASS:-}"
WEB_ES_URL="${DSIEM_WEB_ESURL:-${ES_ADDR}}"
WEB_KBN_URL="${DSIEM_WEB_KBNURL:-http://localhost:5601}"
DSIEM_LOG_DIR="${DSIEM_LOG_DIR:-/dsiem/logs}"

echo "[DSIEM] Starting DSIEM standalone mode"
echo "  ES Address:    ${ES_ADDR}"
echo "  Web ES URL:    ${WEB_ES_URL}"
echo "  Web KBN URL:   ${WEB_KBN_URL}"
echo "  Log Dir:       ${DSIEM_LOG_DIR}"

mkdir -p "${DSIEM_LOG_DIR}"

export DSIEM_WEB_ESURL="${WEB_ES_URL}"
export DSIEM_WEB_KBNURL="${WEB_KBN_URL}"

# Web UI config (supports basic auth in elasticsearch URL)
ES_CONFIG="/dsiem/web/dist/assets/config/esconfig.json"
if [ -f "$ES_CONFIG" ]; then
  if [ -n "$ES_USER" ] && [ -n "$ES_PASS" ]; then
    ES_HOST="${ES_ADDR#https://}"
    ES_HOST="${ES_HOST#http://}"
    ES_JSON="https://${ES_USER}:${ES_PASS}@${ES_HOST}"
  else
    ES_JSON="${ES_ADDR}"
  fi
  cat > "$ES_CONFIG" <<EOF
{
  "elasticsearch": "${ES_JSON}",
  "kibana": "${WEB_KBN_URL}"
}
EOF
fi

cd /dsiem
exec ./dsiem serve -a 0.0.0.0 -p 8080
