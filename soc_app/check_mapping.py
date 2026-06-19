import sys, json
d = json.load(sys.stdin)
for idx in d:
    try:
        print(json.dumps(d[idx]['mappings']['data.srcip'], indent=2))
    except:
        pass
