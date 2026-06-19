import urllib.request
import json
import ssl
import base64

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
auth = 'Basic ' + base64.b64encode(b'admin:SecretPassword').decode()

body = {
  "size": 1,
  "query": {
    "bool": {
      "should": [
        { "prefix": { "agent.name": "dsi-dc" } },
        { "prefix": { "agent.name": "dc" } },
        { "wildcard": { "data.win.system.computer": "*dc*" } }
      ],
      "minimum_should_match": 1
    }
  }
}

req = urllib.request.Request(
    'https://localhost:9200/wazuh-alerts-*/_search',
    data=json.dumps(body).encode(),
    headers={'Content-Type': 'application/json', 'Authorization': auth}
)

try:
    res = urllib.request.urlopen(req, context=ctx)
    data = json.loads(res.read().decode())
    if data['hits']['hits']:
        print(json.dumps(data['hits']['hits'][0]['_source'], indent=2))
    else:
        print('None')
except Exception as e:
    print('Error:', e)
