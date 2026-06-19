#!/bin/bash
# Pre-flight C: Create incident state file
set -e

sudo mkdir -p /var/soc
if [ ! -s /var/soc/incident_state.json ]; then
  echo '{}' | sudo tee /var/soc/incident_state.json > /dev/null
fi
sudo chmod 666 /var/soc/incident_state.json
sudo chmod 755 /var/soc

ls -la /var/soc/
echo "==> Pre-flight C complete."
