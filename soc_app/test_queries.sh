#!/bin/bash
API="http://localhost:8080/api/wazuh-alerts-*/_search"

echo "=== 1. summaryCounts ==="
curl -s -o /dev/null -w "%{http_code}" -X POST "$API" -H "Content-Type: application/json" -d '{"size":0,"query":{"range":{"timestamp":{"gte":"now-24h"}}},"aggs":{"by_severity":{"range":{"field":"rule.level","ranges":[{"key":"low","from":1,"to":7},{"key":"medium","from":7,"to":11},{"key":"high","from":11,"to":15},{"key":"critical","from":15}]}}}}' && echo

echo "=== 2. alertVolume ==="
curl -s -o /dev/null -w "%{http_code}" -X POST "$API" -H "Content-Type: application/json" -d '{"size":0,"query":{"bool":{"must":[{"range":{"timestamp":{"gte":"now-24h"}}},{"range":{"rule.level":{"gte":7}}}]}},"aggs":{"over_time":{"date_histogram":{"field":"timestamp","calendar_interval":"1h","min_doc_count":0},"aggs":{"by_level":{"range":{"field":"rule.level","ranges":[{"key":"medium","from":7,"to":11},{"key":"high","from":11,"to":15},{"key":"critical","from":15}]}}}}}}' && echo

echo "=== 3. topSourceIPs ==="
curl -s -o /dev/null -w "%{http_code}" -X POST "$API" -H "Content-Type: application/json" -d '{"size":0,"query":{"bool":{"must":[{"range":{"timestamp":{"gte":"now-24h"}}},{"range":{"rule.level":{"gte":7}}}]}},"aggs":{"top_ips":{"terms":{"field":"data.srcip","size":10}}}}' && echo

echo "=== 4. topRuleCategories ==="
curl -s -o /dev/null -w "%{http_code}" -X POST "$API" -H "Content-Type: application/json" -d '{"size":0,"query":{"bool":{"must":[{"range":{"timestamp":{"gte":"now-24h"}}},{"range":{"rule.level":{"gte":7}}}]}},"aggs":{"by_group":{"terms":{"field":"rule.groups","size":8}}}}' && echo

echo "=== 5. incidentFeed ==="
curl -s -o /dev/null -w "%{http_code}" -X POST "$API" -H "Content-Type: application/json" -d '{"size":50,"sort":[{"timestamp":{"order":"desc"}}],"query":{"bool":{"must":[{"range":{"timestamp":{"gte":"now-24h"}}},{"range":{"rule.level":{"gte":7}}}]}},"_source":["timestamp","rule.id","rule.level","rule.description","rule.groups","agent.name","agent.ip","data.srcip","data.win.eventdata.targetUserName","data.win.eventdata.subjectUserName","location"]}' && echo

echo "=== ALL TOGETHER (Promise.all simulation) ==="
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -w "%{http_code} " -X POST "$API" -H "Content-Type: application/json" -d '{"size":0}' &
done
wait
echo
echo "Done"
