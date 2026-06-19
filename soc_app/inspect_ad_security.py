import urllib.request, ssl, json

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

print("=== AD Security Events (logon, account changes, etc.) ===")
req = urllib.request.Request(
    'https://localhost:9200/wazuh-alerts-*/_search',
    data=json.dumps({
        "size": 5,
        "query": {"bool": {"should": [
            {"match": {"rule.description": "logon"}},
            {"match": {"rule.description": "logoff"}},
            {"match": {"rule.description": "account"}},
            {"match": {"rule.description": "privilege"}},
            {"match": {"rule.description": "authentication"}}
        ], "minimum_should_match": 1}},
        "sort": [{"timestamp": {"order": "desc"}}],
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
        # Deep inspect data.win structure
        win = d.get('win', {})
        if win:
            print(f"  data.win keys: {list(win.keys())}")
            sys = win.get('system', {})
            if sys:
                print(f"  data.win.system.computer: {sys.get('computer')}")
                print(f"  data.win.system.eventID: {sys.get('eventID')}")
            evt = win.get('eventdata', {})
            if evt:
                print(f"  data.win.eventdata keys: {list(evt.keys())}")
                for k in ['TargetUserName', 'SubjectUserName', 'TargetDomainName', 'IpAddress', 'IpPort', 'LogonType', 'WorkstationName']:
                    if evt.get(k):
                        print(f"  data.win.eventdata.{k}: {evt[k]}")
except Exception as e:
    print(f"Error: {e}")
