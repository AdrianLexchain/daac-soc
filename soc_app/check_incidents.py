import urllib.request, json, ssl, base64
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

auth = "Basic " + base64.b64encode(b"admin:SecretPassword").decode()

# Check incidents by source
req = urllib.request.Request(
    "https://localhost:9200/soc-incidents/_search",
    data=json.dumps({"size": 0, "aggs": {"by_source": {"terms": {"field": "sources", "size": 20}}}}).encode(),
    headers={"Content-Type": "application/json", "Authorization": auth}
)
data = json.loads(urllib.request.urlopen(req, context=ctx).read().decode())
print("=== Incidents by Source ===")
for b in data.get("aggregations", {}).get("by_source", {}).get("buckets", []):
    print(f"  {b['key']}: {b['doc_count']} incidents")

# Check latest 5 incidents
req2 = urllib.request.Request(
    "https://localhost:9200/soc-incidents/_search",
    data=json.dumps({"size": 5, "sort": [{"created_at": {"order": "desc"}}], "_source": ["title", "sources", "severity", "alert_count"]}).encode(),
    headers={"Content-Type": "application/json", "Authorization": auth}
)
data2 = json.loads(urllib.request.urlopen(req2, context=ctx).read().decode())
print("\n=== Latest 5 Incidents ===")
for h in data2.get("hits", {}).get("hits", []):
    s = h["_source"]
    print(f"  {s.get('title', 'N/A')} | sources: {s.get('sources', [])} | severity: {s.get('severity', 'N/A')} | alerts: {s.get('alert_count', 0)}")

# Check raw alerts by source in last 24h
req3 = urllib.request.Request(
    "https://localhost:9200/wazuh-alerts-*/_search",
    data=json.dumps({
        "size": 0,
        "query": {"range": {"timestamp": {"gte": "now-24h"}}},
        "aggs": {"by_source": {"terms": {"script": {"source": "if (doc['agent.name'].size() > 0) { String name = doc['agent.name'].value.toLowerCase(); if (name.startsWith('dsiexch')) return 'exchange'; if (name.startsWith('dsi-dc')) return 'ad'; } if (doc['location'].size() > 0) { String loc = doc['location'].value.toLowerCase(); if (loc.contains('192.168.200.25')) return 'fortigate'; if (loc.contains('192.168.200.100')) return 'checkpoint'; } return 'other';", "lang": "painless"}, "size": 20}}}
    }).encode(),
    headers={"Content-Type": "application/json", "Authorization": auth}
)
try:
    data3 = json.loads(urllib.request.urlopen(req3, context=ctx).read().decode())
    print("\n=== Raw Alerts by Source (last 24h) ===")
    for b in data3.get("aggregations", {}).get("by_source", {}).get("buckets", []):
        print(f"  {b['key']}: {b['doc_count']} alerts")
except Exception as e:
    print(f"\nRaw alert query failed: {e}")
