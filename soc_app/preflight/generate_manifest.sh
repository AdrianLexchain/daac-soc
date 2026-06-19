#!/bin/bash
# Generate rules_manifest.json from local_rules.xml
set -e

cat > /tmp/extract_rules.py << 'PYEOF'
import xml.etree.ElementTree as ET
import json
import re

# Parse local_rules.xml manually since it has multiple <group> tags and possibly invalid syntax
with open('/var/ossec/etc/rules/local_rules.xml', 'r') as f:
    content = f.read()

# Wrap in single root for parsing
wrapped = '<root>' + content + '</root>'
# Replace any stray characters
try:
    root = ET.fromstring(wrapped)
except ET.ParseError as e:
    print(json.dumps([]))
    raise SystemExit

rules = []
for rule in root.iter('rule'):
    rid = rule.get('id')
    level = rule.get('level')
    if not rid:
        continue
    try:
        rid_int = int(rid)
    except ValueError:
        continue
    if rid_int < 100100:
        continue
    desc_el = rule.find('description')
    group_el = rule.find('group')
    desc = (desc_el.text or '').strip() if desc_el is not None else ''
    groups = []
    if group_el is not None and group_el.text:
        groups = [g.strip() for g in group_el.text.split(',') if g.strip()]
    rules.append({
        'id': rid,
        'level': int(level) if level else 0,
        'description': desc,
        'groups': groups
    })

# Deduplicate (keep first occurrence)
seen = set()
unique = []
for r in rules:
    if r['id'] in seen:
        continue
    seen.add(r['id'])
    unique.append(r)

print(json.dumps(sorted(unique, key=lambda r: int(r['id'])), indent=2))
PYEOF

docker cp /tmp/extract_rules.py single-node-wazuh.manager-1:/tmp/extract_rules.py
docker exec single-node-wazuh.manager-1 python3 /tmp/extract_rules.py > /tmp/rules_manifest.json
echo "==> Generated $(wc -l < /tmp/rules_manifest.json) lines, $(grep -c '"id"' /tmp/rules_manifest.json) rules"
head -20 /tmp/rules_manifest.json
