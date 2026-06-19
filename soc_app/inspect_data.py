import urllib.request, ssl, json

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

req = urllib.request.Request(
    'https://localhost:9200/wazuh-alerts-*/_search',
    data=json.dumps({
        "size": 10,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"range": {"rule.level": {"gte": 7}}},
        "_source": ["location", "agent.name", "rule.id", "rule.description", "rule.groups", "data"]
    }).encode(),
    headers={"Content-Type": "application/json"},
    method="POST"
)
req.add_header("Authorization", "Basic YWRtaW46U2VjcmV0UGFzc3dvcmQ=")

try:
    r = urllib.request.urlopen(req, context=ctx, timeout=30)
    data = json.loads(r.read().decode())
    for hit in data.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        print(f"\n--- Rule {src.get('rule',{}).get('id')} | {src.get('rule',{}).get('description','')[:60]} ---")
        print(f"location: {src.get('location')}")
        print(f"agent.name: {src.get('agent',{}).get('name')}")
        print(f"rule.groups: {src.get('rule',{}).get('groups',[])}")
        # Show key data fields
        d = src.get('data', {})
        for k in ['srcip', 'dstip', 'hostname', 'srcname', 'devicevendor', 'srctype', 'win', 'subjectUserName', 'targetUserName', 'srcuser']:
            if k == 'win' and isinstance(d.get(k), dict):
                print(f"data.win: {json.dumps(d[k])[:200]}")
            elif d.get(k):
                print(f"data.{k}: {d[k]}")
        # Show any other data fields that look like entities
        for k, v in d.items():
            if k not in ['srcip','dstip','hostname','srcname','devicevendor','srctype'] and v and not isinstance(v, dict):
                if len(str(v)) < 100:
                    print(f"data.{k}: {v}")
except Exception as e:
    print(f"Error: {e}")
