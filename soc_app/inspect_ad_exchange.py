import urllib.request, ssl, json

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

# Search for AD events (Windows security logs)
print("=== AD / Windows Events ===")
req = urllib.request.Request(
    'https://localhost:9200/wazuh-alerts-*/_search',
    data=json.dumps({
        "size": 5,
        "query": {"bool": {"should": [
            {"match": {"location": "WinEvtLog"}},
            {"match": {"location": "Security"}},
            {"match": {"rule.groups": "windows"}}
        ], "minimum_should_match": 1}},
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
        print(f"\nRule {src.get('rule',{}).get('id')} | {src.get('rule',{}).get('description','')[:60]}")
        print(f"  location: {src.get('location')}")
        print(f"  groups: {src.get('rule',{}).get('groups',[])}")
        d = src.get('data', {})
        for k in ['srcip','dstip','hostname','srcname','dstuser','srcuser','subjectUserName','targetUserName','win']:
            if k == 'win' and isinstance(d.get(k), dict):
                print(f"  data.win: {json.dumps(d[k])[:300]}")
            elif d.get(k):
                print(f"  data.{k}: {d[k]}")
except Exception as e:
    print(f"Error: {e}")

# Search for Exchange events
print("\n\n=== Exchange Events ===")
req2 = urllib.request.Request(
    'https://localhost:9200/wazuh-alerts-*/_search',
    data=json.dumps({
        "size": 5,
        "query": {"bool": {"should": [
            {"match": {"location": "Exchange"}},
            {"match": {"location": "MSExchange"}},
            {"match": {"rule.groups": "exchange"}}
        ], "minimum_should_match": 1}},
        "_source": ["location", "agent.name", "rule.id", "rule.description", "rule.groups", "data"]
    }).encode(),
    headers={"Content-Type": "application/json"},
    method="POST"
)
req2.add_header("Authorization", "Basic YWRtaW46U2VjcmV0UGFzc3dvcmQ=")
try:
    r = urllib.request.urlopen(req2, context=ctx, timeout=30)
    data = json.loads(r.read().decode())
    for hit in data.get("hits", {}).get("hits", []):
        src = hit.get("_source", {})
        print(f"\nRule {src.get('rule',{}).get('id')} | {src.get('rule',{}).get('description','')[:60]}")
        print(f"  location: {src.get('location')}")
        print(f"  groups: {src.get('rule',{}).get('groups',[])}")
        d = src.get('data', {})
        for k in ['srcip','dstip','hostname','srcname','dstuser','srcuser','subjectUserName','targetUserName','win']:
            if k == 'win' and isinstance(d.get(k), dict):
                print(f"  data.win: {json.dumps(d[k])[:300]}")
            elif d.get(k):
                print(f"  data.{k}: {d[k]}")
except Exception as e:
    print(f"Error: {e}")
