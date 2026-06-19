import yaml

COMPOSE_PATH = '/home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml'

with open(COMPOSE_PATH) as f:
    dc = yaml.safe_load(f)

# Remove legacy logstash/filebeat services if present from earlier attempts
for svc in ('logstash', 'dsiem-filebeat'):
    dc['services'].pop(svc, None)

# --- pro-engine: Alert enrichment + DSIEM forwarding ---
pro_engine = {
    'image': 'pro-engine:latest',
    'container_name': 'pro-engine',
    'restart': 'always',
    'ports': ['8081:8081'],
    'environment': [
        'REDIS_ADDR=soc-redis:6379',
        'OPENSEARCH_ADDR=https://wazuh.indexer:9200',
        'OPENSEARCH_USER=admin',
        'OPENSEARCH_PASS=SecretPassword',
        'DSIEM_ADDR=http://dsiem:8080'
    ],
    'depends_on': ['wazuh.indexer', 'soc-redis', 'dsiem'],
    'links': [
        'wazuh.indexer:single-node-wazuh.indexer-1',
        'soc-redis:soc-redis',
        'dsiem:dsiem'
    ]
}
if 'pro-engine' in dc['services']:
    dc['services']['pro-engine'].update(pro_engine)
else:
    dc['services']['pro-engine'] = pro_engine

# --- DSIEM: Correlation engine (internal only, no host port) ---
dc['services']['dsiem'] = {
    'image': 'dsiem:latest',
    'container_name': 'dsiem',
    'restart': 'always',
    'environment': [
        'ES_ADDR=https://wazuh.indexer:9200',
        'ES_USER=admin',
        'ES_PASS=SecretPassword',
        'DSIEM_WEB_ESURL=https://wazuh.indexer:9200',
        'DSIEM_WEB_KBNURL=https://wazuh.dashboard:5601'
    ],
    'volumes': ['dsiem-logs:/dsiem/logs'],
    'depends_on': ['wazuh.indexer'],
    'links': ['wazuh.indexer:single-node-wazuh.indexer-1']
}

# --- alarm-shipper: offline replacement for Filebeat + Logstash ---
dc['services']['alarm-shipper'] = {
    'image': 'alarm-shipper:latest',
    'container_name': 'alarm-shipper',
    'restart': 'always',
    'ports': ['8082:8082'],
    'environment': [
        'LOG_DIR=/var/log/dsiem',
        'OPENSEARCH_HOST=wazuh.indexer',
        'OPENSEARCH_PORT=9200',
        'OPENSEARCH_USER=admin',
        'OPENSEARCH_PASS=SecretPassword'
    ],
    'volumes': ['dsiem-logs:/var/log/dsiem:ro'],
    'depends_on': ['dsiem', 'wazuh.indexer'],
    'links': [
        'wazuh.indexer:single-node-wazuh.indexer-1',
        'dsiem:dsiem'
    ]
}

if 'volumes' not in dc:
    dc['volumes'] = {}
dc['volumes']['dsiem-logs'] = None

with open(COMPOSE_PATH, 'w') as f:
    yaml.dump(dc, f, default_flow_style=False, sort_keys=False, allow_unicode=True)

print('OK - pro-engine + DSIEM + alarm-shipper added to docker-compose.yml')
print('  Images required (must exist locally): dsiem:latest, pro-engine:latest, alarm-shipper:latest')
