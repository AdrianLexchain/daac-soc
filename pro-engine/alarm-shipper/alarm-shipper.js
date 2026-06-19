const fs = require('fs');
const path = require('path');
const https = require('https');

const LOG_DIR = process.env.LOG_DIR || '/var/log/dsiem';
const OS_HOST = process.env.OPENSEARCH_HOST || 'wazuh.indexer';
const OS_PORT = parseInt(process.env.OPENSEARCH_PORT || '9200', 10);
const OS_USER = process.env.OPENSEARCH_USER || 'admin';
const OS_PASS = process.env.OPENSEARCH_PASS || 'SecretPassword';
const POLL_MS = parseInt(process.env.POLL_INTERVAL_MS || '1000', 10);
const HEALTH_PORT = process.env.HEALTH_PORT || '8082';

const AUTH = 'Basic ' + Buffer.from(`${OS_USER}:${OS_PASS}`).toString('base64');
const offsets = new Map();
const stats = { alarms: 0, events: 0, errors: 0, lastError: null };

const FILES = [
  { name: 'siem_alarms.json', handler: handleAlarm },
  { name: 'siem_alarm_events.json', handler: handleAlarmEvent },
];

function osRequest(method, reqPath, body) {
  return new Promise((resolve, reject) => {
    const options = {
      hostname: OS_HOST,
      port: OS_PORT,
      path: reqPath,
      method,
      headers: {
        Authorization: AUTH,
        'Content-Type': 'application/json',
        Host: `${OS_HOST}:${OS_PORT}`,
      },
      rejectUnauthorized: false,
    };
    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => {
        if (res.statusCode >= 400) {
          reject(new Error(`HTTP ${res.statusCode}: ${data.slice(0, 300)}`));
          return;
        }
        try {
          resolve(data ? JSON.parse(data) : {});
        } catch {
          resolve({ raw: data });
        }
      });
    });
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

function unixToIso(sec) {
  if (!sec) return new Date().toISOString();
  const n = Number(sec);
  if (!Number.isFinite(n)) return new Date().toISOString();
  return new Date(n * 1000).toISOString();
}

function indexForDate(iso) {
  const d = new Date(iso);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const day = String(d.getUTCDate()).padStart(2, '0');
  return `siem_alarms-${y}.${m}.${day}`;
}

async function findAlarmIndex(alarmId) {
  try {
    const res = await osRequest('POST', '/siem_alarms-*/_search', {
      size: 1,
      query: { term: { 'alarm_id.keyword': alarmId } },
      _source: false,
    });
    const hit = res.hits?.hits?.[0];
    return hit ? hit._index : null;
  } catch {
    return null;
  }
}

async function handleAlarm(raw) {
  const alarm = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (!alarm.alarm_id) return;

  const timestamp = unixToIso(alarm.created_time);
  const updated_time = unixToIso(alarm.update_time);
  let targetIndex = await findAlarmIndex(alarm.alarm_id);
  if (!targetIndex) targetIndex = indexForDate(updated_time);

  const doc = {
    alarm_id: alarm.alarm_id,
    title: alarm.title,
    status: alarm.status,
    kingdom: alarm.kingdom,
    category: alarm.category,
    timestamp,
    updated_time,
    updated_at: updated_time,
    started_at: timestamp,
    risk: alarm.risk,
    risk_class: alarm.risk_class,
    src_ips: alarm.src_ips,
    dst_ips: alarm.dst_ips,
    rules: alarm.rules,
    networks: alarm.networks,
    perm_index: targetIndex,
  };
  if (alarm.intel_hits) doc.intel_hits = alarm.intel_hits;
  if (alarm.vulnerabilities) doc.vulnerabilities = alarm.vulnerabilities;
  if (alarm.custom_data) doc.custom_data = alarm.custom_data;
  if (alarm.tag) doc.tag = alarm.tag;

  // Risk-ordered merge (same logic as Logstash painless script)
  let existing = null;
  try {
    existing = await osRequest('GET', `/${targetIndex}/_doc/${encodeURIComponent(alarm.alarm_id)}`);
  } catch {
    existing = null;
  }
  if (existing?._source) {
    const cur = existing._source;
    const incomingRisk = Number(alarm.risk ?? 0);
    const existingRisk = Number(cur.risk ?? 0);
    if (incomingRisk < existingRisk) return;
    if (incomingRisk === existingRisk) {
      const oldTm = Date.parse(cur.updated_time || 0);
      const newTm = Date.parse(updated_time);
      if (newTm < oldTm) return;
    }
  }

  await osRequest('PUT', `/${targetIndex}/_doc/${encodeURIComponent(alarm.alarm_id)}`, doc);
  stats.alarms++;
}

async function handleAlarmEvent(raw) {
  const ev = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (!ev.alarm_id) return;

  const d = new Date();
  const idx = `siem_alarm_events-${d.getUTCFullYear()}.${String(d.getUTCMonth() + 1).padStart(2, '0')}.${String(d.getUTCDate()).padStart(2, '0')}`;
  const id = ev.event_id || `${ev.alarm_id}-${ev.stage}-${Date.now()}`;

  await osRequest('PUT', `/${idx}/_doc/${encodeURIComponent(id)}`, {
    alarm_id: ev.alarm_id,
    event_id: ev.event_id,
    stage: ev.stage,
    '@timestamp': new Date().toISOString(),
  });
  stats.events++;
}

function readNewLines(filePath) {
  const key = filePath;
  if (!offsets.has(key)) {
    const size = fs.existsSync(filePath) ? fs.statSync(filePath).size : 0;
    offsets.set(key, size);
    return [];
  }

  if (!fs.existsSync(filePath)) return [];
  const stat = fs.statSync(filePath);
  const prev = offsets.get(key);
  if (stat.size <= prev) return [];
  if (stat.size < prev) {
    offsets.set(key, 0);
  }

  const fd = fs.openSync(filePath, 'r');
  const start = offsets.get(key);
  const len = stat.size - start;
  const buf = Buffer.alloc(len);
  fs.readSync(fd, buf, 0, len, start);
  fs.closeSync(fd);
  offsets.set(key, stat.size);

  return buf
    .toString('utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
}

async function pollOnce() {
  for (const { name, handler } of FILES) {
    const filePath = path.join(LOG_DIR, name);
    const lines = readNewLines(filePath);
    for (const line of lines) {
      try {
        await handler(line);
      } catch (err) {
        stats.errors++;
        stats.lastError = err.message;
        console.error(`[shipper] ${name}: ${err.message}`);
      }
    }
  }
}

function startHealth() {
  const http = require('http');
  http
    .createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', ...stats, log_dir: LOG_DIR }));
    })
    .listen(parseInt(HEALTH_PORT, 10), () => {
      console.log(`[shipper] health on :${HEALTH_PORT}`);
    });
}

async function main() {
  console.log(`[shipper] watching ${LOG_DIR}`);
  console.log(`[shipper] opensearch https://${OS_HOST}:${OS_PORT}`);
  startHealth();
  for (;;) {
    await pollOnce();
    await new Promise((r) => setTimeout(r, POLL_MS));
  }
}

main().catch((err) => {
  console.error('[shipper] fatal:', err);
  process.exit(1);
});
