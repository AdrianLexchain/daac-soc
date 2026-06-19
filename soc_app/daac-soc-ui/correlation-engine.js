const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const redis = require('redis');
const { normalizeAlert, isInternalIp } = require('./normalize');
const { isNoiseDomainOrIp, isNoiseUser, isExternalCloudIP } = require('./noise-filter');

/* ─── Configuration ─── */
const OPENSEARCH_HOST = process.env.OPENSEARCH_HOST || 'single-node-wazuh.indexer-1';
const OPENSEARCH_PORT = parseInt(process.env.OPENSEARCH_PORT, 10) || 9200;
const OPENSEARCH_AUTH = process.env.OPENSEARCH_AUTH || 'Basic c29jLXdyaXRlcjpTb2NXcml0ZXIyMDI2IQ==';
const WAZUH_INDEX = process.env.WAZUH_INDEX || 'wazuh-alerts-*';
const INCIDENT_INDEX = process.env.INCIDENT_INDEX || 'soc-incidents';
const STATE_FILE = process.env.STATE_FILE || '/var/soc/engine_state.json';
const POLL_INTERVAL_MS = parseInt(process.env.POLL_INTERVAL_MS, 10) || 3_000;
const SLIDING_WINDOW_MIN = parseInt(process.env.SLIDING_WINDOW_MIN, 10) || 240;
const REDIS_TTL = parseInt(process.env.REDIS_TTL, 10) || 1_800;
const MAX_LEASE_AGE_MS = parseInt(process.env.MAX_LEASE_AGE_MS, 10) || 24 * 60 * 60 * 1000;
const REDIS_URL = process.env.REDIS_URL || 'redis://soc-redis:6379';

/* ─── Redis Client ─── */
let redisClient = null;
async function connectRedis() {
  try {
    redisClient = redis.createClient({ url: REDIS_URL });
    redisClient.on('error', err => console.error('Redis error:', err.message));
    await redisClient.connect();
    console.log('Connected to Redis at', REDIS_URL);
  } catch (e) {
    console.error('Redis connection failed:', e.message);
    redisClient = null;
  }
}

/* ─── Entity Graph: Store bindings from AD logon events ─── */
async function storeEntityBindings(alert) {
  if (!redisClient) return;
  const s = alert._source || alert;
  const src = detectSource(alert);
  if (src !== 'ad' && src !== 'windows') return;

  // Extract entities from normalized fields (normalizeAlert already called upstream)
  const ip = alert._n.source_ip;
  const user = alert._n.user;
  const host = alert._n.host;

  if (!ip || !user) return;

  const eventId = alert._n.event_id;

  // Event 4634 = Account Logoff → immediately invalidate lease
  if (eventId === '4634' || eventId === 4634) {
    try {
      await redisClient.del(`ip:${ip}`);
      await redisClient.del(`user:${user.toLowerCase()}`);
      if (host) await redisClient.del(`host:${host.toLowerCase()}`);
      console.log(`[Lease] Invalidated lease for ${user} / ${ip} (Event 4634 logoff)`);
    } catch (e) {
      console.error('Redis delete error:', e.message);
    }
    return;
  }

  // Only create leases for successful logons (Event 4624)
  const isLogonEvent = eventId === '4624' || eventId === 4624;
  if (!isLogonEvent) return;

  const binding = JSON.stringify({ user, host: host || '', timestamp: alert._n.timestamp });
  try {
    // 30-min TTL — will auto-expire if no new logon
    await redisClient.setEx(`ip:${ip}`, REDIS_TTL, binding);
    await redisClient.setEx(`user:${user.toLowerCase()}`, REDIS_TTL, JSON.stringify({ ip, host: host || '', timestamp: alert._n.timestamp }));
    if (host) await redisClient.setEx(`host:${host.toLowerCase()}`, REDIS_TTL, JSON.stringify({ ip, user, timestamp: alert._n.timestamp }));
    console.log(`[Lease] Stored lease for ${user} / ${ip} (TTL ${REDIS_TTL}s)`);
  } catch (e) {
    console.error('Redis store error:', e.message);
  }
}

/* ─── Entity Graph: Enrich alerts from Redis ─── */
async function enrichFromRedis(alert) {
  if (!redisClient) return alert;
  const srcip = alert._n.source_ip;

  // If alert has IP but no user, try to resolve user from Redis
  if (srcip && !alert._n.user) {
    try {
      const binding = await redisClient.get(`ip:${srcip}`);
      if (binding) {
        const parsed = JSON.parse(binding);
        // Check max lease age (24h) — delete if stale to prevent false correlations
        const leaseTime = new Date(parsed.timestamp).getTime();
        const now = Date.now();
        if (now - leaseTime > MAX_LEASE_AGE_MS) {
          await redisClient.del(`ip:${srcip}`);
          await redisClient.del(`user:${parsed.user?.toLowerCase()}`);
          console.log(`[Lease] Deleted stale lease for ${parsed.user} / ${srcip} (age ${Math.round((now - leaseTime)/60000)}min)`);
        } else if (parsed.user) {
          // Enrich the normalized object directly
          alert._n.user = parsed.user;
          if (parsed.host && !alert._n.host) alert._n.host = parsed.host;
        }
      }
    } catch (e) { /* ignore enrichment failures */ }
  }
  return alert;
}

/* ─── Source Detection ─── */
const FORTIGATE_SUBTYPES = ['webfilter', 'ips', 'virus', 'appctrl', 'anomaly', 'emailfilter'];
function detectSource(alert) {
  const s = alert._source || alert;
  const subtype = s.data?.subtype?.toLowerCase();
  if (subtype && FORTIGATE_SUBTYPES.includes(subtype)) return 'fortigate';
  const extra = s.data?.extra_data?.toLowerCase() || '';
  if (extra.includes('fg') || extra.includes('forti')) return 'fortigate';
  const location = (s.location || '').toLowerCase();
  if (location.includes('192.168.200.25')) return 'fortigate';
  if (location.includes('192.168.200.100')) return 'checkpoint';
  const dataType = s.data?.type?.toLowerCase() || '';
  if (dataType === 'utm' || dataType === 'traffic' || dataType === 'event') return 'fortigate';

  // Agent.name is the most reliable endpoint identifier — check BEFORE rule.groups
  const agentName = (s.agent?.name || '').toLowerCase();
  if (agentName.startsWith('dsiexch')) return 'exchange';
  if (agentName.startsWith('dsi-dc') || agentName.startsWith('dc')) return 'ad';

  const groups = (s.rule?.groups || []).map(g => g.toLowerCase());
  const desc = (s.rule?.description || '').toLowerCase();

  if (groups.some(g => g.includes('windows'))) {
    const computer = s.data?.win?.system?.computer?.toLowerCase() || '';
    if (computer.includes('exch')) return 'exchange';
    if (groups.some(g => g.includes('authentication') || g.includes('security'))) return 'ad';
    return 'windows';
  }
  if (groups.some(g => g.includes('syslog'))) {
    if (desc.includes('checkpoint')) return 'checkpoint';
    return 'linux';
  }
  if (desc.includes('checkpoint')) return 'checkpoint';
  return 'wazuh';
}

/* ─── Entity Normalization Helper ─── */
function isIP(str) {
  if (!str || typeof str !== 'string') return false;
  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  return ipv4Regex.test(str.trim());
}

/* ─── Entity Normalization ─── */
function normalizeEntities(alert) {
  const s = alert._source || alert;
  const ips = new Set();
  const users = new Set();
  const hosts = new Set();
  const urls = new Set();
  const source_ips = new Set();      // internal source IPs only — merge keys
  const source_users = new Set();  // authenticated users — merge keys
  const noise = ['-', 'N/A', 'SYSTEM', 'wazuh.manager', 'wazuh-server', ''];

  function add(type, val) {
    if (!val || typeof val !== 'string') return;
    const trimmed = val.trim();
    if (noise.includes(trimmed)) return;
    
    // Fix Bug #3 (FortiGate hostname field stores IPs)
    if (type === 'host' && isIP(trimmed)) {
      ips.add(trimmed);
    } else if (type === 'ip') {
      ips.add(trimmed);
    } else if (type === 'user') {
      users.add(trimmed);
    } else if (type === 'host') {
      hosts.add(trimmed);
    } else if (type === 'url') {
      urls.add(trimmed);
    }
  }

  // IPs — read from normalized fields (normalizeAlert already called upstream)
  add('ip', alert._n.source_ip);
  add('ip', alert._n.dest_ip);
  add('ip', s.agent?.ip); // fallback for agent IP not captured in normalizeAlert

  // Users
  add('user', alert._n.user);

  // Hosts
  add('host', alert._n.host);

  // URLs / Domains
  add('url', alert._n.domain);

  // Track source_ips (internal, non-noise IPs only) for anchor-based merging
  if (alert._n.source_ip && isInternalIp(alert._n.source_ip) && !isNoiseDomainOrIp(null, alert._n.source_ip)) {
    source_ips.add(alert._n.source_ip);
  }

  // Track source_users (non-noise authenticated users) for anchor-based merging
  if (alert._n.user && !isNoiseUser(alert._n.user)) {
    source_users.add(alert._n.user);
  }

  return {
    ips: Array.from(ips),
    users: Array.from(users),
    hosts: Array.from(hosts),
    urls: Array.from(urls),
    source_ips: Array.from(source_ips),
    source_users: Array.from(source_users),
    external_ips: Array.from(ips).filter(ip => !isInternalIp(ip) && isExternalCloudIP(ip)),
    all: [...Array.from(ips), ...Array.from(users), ...Array.from(hosts), ...Array.from(urls)]
  };
}

/* ─── OpenSearch Helper ─── */
function osRequest(method, path, body) {
  return new Promise((resolve, reject) => {
    const options = {
      hostname: OPENSEARCH_HOST,
      port: OPENSEARCH_PORT,
      path,
      method,
      headers: {
        'Authorization': OPENSEARCH_AUTH,
        'Content-Type': 'application/json'
      },
      rejectUnauthorized: false
    };

    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try { resolve(JSON.parse(data)); }
        catch (e) { reject(new Error(`Invalid JSON: ${data.slice(0,200)}`)); }
      });
    });

    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

/* ─── State Management ─── */
function loadState() {
  try {
    if (fs.existsSync(STATE_FILE)) {
      return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    }
  } catch (e) { console.error('State load error:', e.message); }
  return { lastProcessed: null };
}

function saveState(state) {
  try {
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));
  } catch (e) { console.error('State save error:', e.message); }
}

/* ─── Alert Fetching ─── */
async function fetchAlerts(since) {
  const gte = since || new Date(Date.now() - SLIDING_WINDOW_MIN * 60 * 1000).toISOString();
  const body = {
    size: 2000,
    sort: [{ timestamp: { order: 'asc' } }],
    query: {
      bool: {
        must: [{ range: { timestamp: { gte } } }]
      }
    },
    _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups', 'agent.name', 'agent.ip', 'location', 'data']
  };
  const data = await osRequest('POST', `/${WAZUH_INDEX}/_search`, body);
  return data.hits?.hits || [];
}

/* ─── Union-Find (Disjoint Set) for Entity Clustering ─── */
class UnionFind {
  constructor() { this.parent = new Map(); }
  makeSet(x) { if (!this.parent.has(x)) this.parent.set(x, x); }
  find(x) {
    this.makeSet(x);
    if (this.parent.get(x) !== x) this.parent.set(x, this.find(this.parent.get(x)));
    return this.parent.get(x);
  }
  union(x, y) {
    const px = this.find(x), py = this.find(y);
    if (px !== py) this.parent.set(py, px);
  }
  groups() {
    const map = new Map();
    for (const [k] of this.parent) {
      const root = this.find(k);
      if (!map.has(root)) map.set(root, []);
      map.get(root).push(k);
    }
    return Array.from(map.values());
  }
}

/* ─── Source Labels for Human-Readable Titles ─── */
function getSourceLabel(source) {
  const labels = {
    fortigate: 'FortiGate',
    checkpoint: 'CheckPoint',
    ad: 'AD',
    exchange: 'Exchange',
    windows: 'Windows',
    linux: 'Linux',
    wazuh: 'Wazuh',
  };
  return labels[source] || source;
}

/* ─── Deduplication Pre-Pass ─── */
// Groups alerts with identical (source_ip, rule_id, source_type) into a single
// representative alert. Prevents 791 identical "URL blocked" alerts from being
// treated as 791 separate items in correlation.
function deduplicateAlerts(alerts) {
  const groups = new Map(); // key: "srcip|ruleId|source" -> { alert, count, allIds }
  for (const a of alerts) {
    const srcip = a._n.source_ip || 'none';
    const ruleId = a._n.rule_id || 'none';
    const source = detectSource(a);
    const key = `${srcip}|${ruleId}|${source}`;
    if (!groups.has(key)) {
      groups.set(key, { alert: a, count: 1, allIds: [a._id] });
    } else {
      const g = groups.get(key);
      g.count++;
      g.allIds.push(a._id);
    }
  }
  const deduped = [];
  for (const [, g] of groups) {
    g.alert._dedup_count = g.count;
    g.alert._dedup_ids = g.allIds;
    deduped.push(g.alert);
  }
  return deduped;
}

/* ─── Incident Builder ─── */
function buildIncident(alerts, ruleType, title, killChain, mitre, priority) {
  // Calculate real alert count (including dedup)
  let realAlertCount = 0;
  const allRealIds = [];
  for (const a of alerts) {
    const count = a._dedup_count || 1;
    realAlertCount += count;
    if (a._dedup_ids) {
      allRealIds.push(...a._dedup_ids);
    } else {
      allRealIds.push(a._id);
    }
  }

  const timestamps = alerts.map(a => new Date(a._source.timestamp));
  const firstSeen = new Date(Math.min(...timestamps));
  const lastSeen = new Date(Math.max(...timestamps));
  const maxLevel = Math.max(...alerts.map(a => a._source.rule?.level || 0));

  // Volume-weighted severity: boost severity based on alert count
  let effectiveLevel = maxLevel;
  if (realAlertCount >= 100) effectiveLevel = Math.max(effectiveLevel, 11);  // 100+ alerts = at least HIGH
  if (realAlertCount >= 50)  effectiveLevel = Math.max(effectiveLevel, 7);   // 50+ alerts = at least MEDIUM
  const severity = effectiveLevel >= 15 ? 'critical' : effectiveLevel >= 11 ? 'high' : effectiveLevel >= 7 ? 'medium' : 'low';

  const allEntities = { ips: new Set(), users: new Set(), hosts: new Set(), urls: new Set(), source_ips: new Set(), source_users: new Set() };
  const externalIps = new Set();
  const allSources = new Set();
  const ruleCounts = {};

  for (const a of alerts) {
    const ents = normalizeEntities(a);
    // Internal IPs go directly to display, external cloud IPs tracked separately
    for (const ip of ents.ips) {
      if (isInternalIp(ip)) {
        allEntities.ips.add(ip);
      } else {
        externalIps.add(ip);
      }
    }
    ents.users.forEach(v => allEntities.users.add(v));
    ents.hosts.forEach(v => allEntities.hosts.add(v));
    ents.urls.forEach(v => allEntities.urls.add(v));
    ents.source_ips.forEach(v => allEntities.source_ips.add(v));
    ents.source_users.forEach(v => allEntities.source_users.add(v));
    allSources.add(detectSource(a));
    const rid = a._source.rule?.id || 'unknown';
    ruleCounts[rid] = (ruleCounts[rid] || 0) + (a._dedup_count || 1);
  }

  // Limit external IPs in display: top 5 by frequency (not 38+ AWS/CDN IPs)
  const topExternalIps = Array.from(externalIps).slice(0, 5);
  topExternalIps.forEach(ip => allEntities.ips.add(ip));

  const topRules = Object.entries(ruleCounts)
    .map(([id, count]) => {
      const a = alerts.find(x => x._source.rule?.id === id);
      return { id, description: a?._source.rule?.description || '', count };
    })
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);

  const severityBreakdown = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const a of alerts) {
    const count = a._dedup_count || 1;
    const lvl = a._source.rule?.level || 0;
    if (lvl >= 15) severityBreakdown.critical += count;
    else if (lvl >= 11) severityBreakdown.high += count;
    else if (lvl >= 7) severityBreakdown.medium += count;
    else severityBreakdown.low += count;
  }

  // Better title logic: if >80% of alerts share the same rule, use that rule's description
  let finalTitle = title;
  if (ruleType !== 'cross_source' && topRules.length > 0) {
    const topRule = topRules[0];
    const topRuleRatio = topRule.count / realAlertCount;
    if (topRuleRatio > 0.8 && topRule.description) {
      const primaryEntity = Array.from(allEntities.source_users)[0] ||
                           Array.from(allEntities.source_ips)[0] ||
                           Array.from(allEntities.hosts)[0] || 'unknown';
      if (allSources.size === 1) {
        finalTitle = `${getSourceLabel([...allSources][0])}: ${topRule.description} — ${primaryEntity}`;
      } else {
        finalTitle = `${topRule.description} — ${primaryEntity}`;
      }
    }
  }

  // Fix Bug #15 (Generate crypto hash for unique incident IDs)
  const hashInput = `${finalTitle}-${firstSeen.toISOString()}-${allRealIds.slice(0, 20).join(',')}`;
  const hash = crypto.createHash('md5').update(hashInput).digest('hex').slice(0, 6).toUpperCase();
  const incidentId = `INC-${firstSeen.toISOString().slice(0,10).replace(/-/g,'')}-${hash}`;

  return {
    type: 'incident',
    incident_id: incidentId,
    title: finalTitle,
    severity,
    severity_score: effectiveLevel,
    status: 'open',
    rule_type: ruleType,
    kill_chain_stage: killChain,
    mitre_tactic: mitre || 'unmapped',
    alert_count: realAlertCount,
    alert_ids: allRealIds,
    entities: {
      ips: Array.from(allEntities.ips),
      users: Array.from(allEntities.users),
      hosts: Array.from(allEntities.hosts),
      urls: Array.from(allEntities.urls),
      source_ips: Array.from(allEntities.source_ips),
      source_users: Array.from(allEntities.source_users)
    },
    sources: Array.from(allSources),
    first_seen: firstSeen.toISOString(),
    last_seen: lastSeen.toISOString(),
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    stats: {
      top_rules: topRules,
      severity_breakdown: severityBreakdown
    }
  };
}

/* ─── Infrastructure IPs to exclude from clustering ─── */
const INFRA_IPS = new Set([
  '192.168.120.2', '192.168.120.1', '192.168.18.53', '192.168.21.5',
  '10.200.128.1', '10.200.128.2', '10.200.131.1'
]);

function isInfraIP(ip) {
  if (!ip) return false;
  if (INFRA_IPS.has(ip)) return true;
  // Exclude common gateway patterns but only inside internal subnets (Fix Bug #16)
  if ((ip.startsWith('192.168.') || ip.startsWith('10.')) && 
      (ip.endsWith('.1') || ip.endsWith('.2') || ip.endsWith('.254'))) {
    return true;
  }
  return false;
}

/* ─── Correlation Rules (NEW PIPELINE ORDER) ─── */
// Stage 1: Targeted rules FIRST (brute force, lateral movement, recon, account compromise, firewall drops)
// Stage 2: Cross-source correlation (same entity across FortiGate + AD + Checkpoint + Exchange)
// Stage 3: Host/endpoint clustering (remaining alerts from same Wazuh agent)
// Stage 4: Generic entity clustering (LAST RESORT, with strict caps)

const MAX_CLUSTER_SIZE = 30; // Cap for generic entity clusters

function runCorrelationRules(alerts) {
  const incidents = [];
  const consumed = new Set();

  // Sort by timestamp
  alerts.sort((a, b) => new Date(a._source.timestamp) - new Date(b._source.timestamp));

  // Helper: find unconsumed alerts within time window
  function withinWindow(baseAlert, minutes, predicate) {
    const baseTime = new Date(baseAlert._source.timestamp).getTime();
    return alerts.filter(a => {
      if (consumed.has(a._id)) return false;
      const t = new Date(a._source.timestamp).getTime();
      return t >= baseTime && t <= baseTime + minutes * 60 * 1000 && predicate(a);
    });
  }

  // ────────────────────────────────────────────────
  // STAGE 1: TARGETED RULES (highest priority first)
  // ────────────────────────────────────────────────

  // --- Rule: Lateral Movement (priority 80) ---
  // Firewall block/drop followed by auth success from same IP
  for (const fw of alerts) {
    if (consumed.has(fw._id)) continue;
    const src = detectSource(fw);
    if (!['fortigate', 'checkpoint'].includes(src)) continue;
    const action = (fw._source.data?.action || '').toLowerCase();
    if (!['blocked', 'dropped', 'detected', 'drop'].includes(action) && src !== 'checkpoint') continue;
    const srcip = fw._source.data?.srcip;
    if (!srcip) continue;

    const related = withinWindow(fw, 30, b => {
      const groups = b._source.rule?.groups || [];
      const isAuth = groups.some(g => g.toLowerCase().includes('authentication_success')) ||
                     groups.some(g => g.toLowerCase().includes('logon_success'));
      const winIP = b._source.data?.win?.eventdata?.IpAddress;
      const sameIP = b._source.data?.srcip === srcip || winIP === srcip;
      return sameIP && isAuth;
    });

    if (related.length > 0) {
      const all = [fw, ...related];
      incidents.push(buildIncident(all, 'lateral_movement', `Possible Lateral Movement from ${srcip}`, 'Lateral Movement', 'T1021'));
      all.forEach(x => consumed.add(x._id));
    }
  }

  // --- Rule: Account Compromise (priority 70) ---
  // Same user, 2+ different source IPs within 1 hour
  const userIps = new Map();
  for (const a of alerts) {
    if (consumed.has(a._id)) continue;
    const ents = normalizeEntities(a);
    for (const user of ents.source_users) {
      for (const ip of ents.source_ips) {
        if (isInfraIP(ip)) continue;
        if (!userIps.has(user)) userIps.set(user, []);
        userIps.get(user).push({ ip, time: new Date(a._source.timestamp).getTime() });
      }
    }
  }
  for (const [user, entries] of userIps) {
    const byHour = new Map();
    for (const { ip, time } of entries) {
      const hour = Math.floor(time / (60 * 60 * 1000));
      if (!byHour.has(hour)) byHour.set(hour, new Set());
      byHour.get(hour).add(ip);
    }
    for (const [hour, ips] of byHour) {
      if (ips.size >= 2) {
        const related = alerts.filter(a => {
          if (consumed.has(a._id)) return false;
          const ents = normalizeEntities(a);
          return ents.source_users.includes(user) && new Date(a._source.timestamp).getTime() >= hour * 60 * 60 * 1000 && new Date(a._source.timestamp).getTime() < (hour + 1) * 60 * 60 * 1000;
        });
        if (related.length > 0) {
          incidents.push(buildIncident(related, 'account_compromise', `Possible Account Compromise: ${user} (${ips.size} locations)`, 'Initial Access', 'T1078'));
          related.forEach(x => consumed.add(x._id));
        }
      }
    }
  }

  // --- Rule: Brute Force (priority 60) ---
  // 5+ auth failures from same IP within 10 minutes
  for (const a of alerts) {
    if (consumed.has(a._id)) continue;
    const srcip = a._source.data?.srcip || a._source.data?.win?.eventdata?.IpAddress;
    if (!srcip) continue;
    const related = withinWindow(a, 10, b => {
      const groups = b._source.rule?.groups || [];
      const isAuthFail = groups.some(g => g.toLowerCase().includes('authentication_failed')) ||
                        (b._source.rule?.description || '').toLowerCase().includes('authentication failure');
      const bIp = b._source.data?.srcip || b._source.data?.win?.eventdata?.IpAddress;
      const sameIP = bIp === srcip;
      return sameIP && isAuthFail;
    });
    if (related.length >= 5) {
      const all = [a, ...related];
      incidents.push(buildIncident(all, 'brute_force', `Brute Force from ${srcip}`, 'Credential Access', 'T1110'));
      all.forEach(x => consumed.add(x._id));
    }
  }

  // --- Rule: Reconnaissance (priority 50) ---
  // Same source IP targeting 3+ different destinations
  const ipTargets = new Map();
  for (const a of alerts) {
    if (consumed.has(a._id)) continue;
    const srcip = a._source.data?.srcip;
    const dstip = a._source.data?.dstip;
    if (!srcip || !dstip || isInfraIP(srcip)) continue;
    if (!ipTargets.has(srcip)) ipTargets.set(srcip, new Set());
    ipTargets.get(srcip).add(dstip);
  }
  for (const [srcip, targets] of ipTargets) {
    if (targets.size >= 3) {
      const related = alerts.filter(a => !consumed.has(a._id) && a._source.data?.srcip === srcip);
      if (related.length > 0) {
        incidents.push(buildIncident(related, 'recon', `Reconnaissance from ${srcip} (${targets.size} targets)`, 'Reconnaissance', 'T1046'));
        related.forEach(x => consumed.add(x._id));
      }
    }
  }

  // --- Rule: Repeated Firewall Drops (priority 40) ---
  const dropIps = new Map();
  for (const a of alerts) {
    if (consumed.has(a._id)) continue;
    const src = detectSource(a);
    if (!['fortigate', 'checkpoint'].includes(src)) continue;
    const action = (a._source.data?.action || '').toLowerCase();
    const desc = (a._source.rule?.description || '').toLowerCase();
    const isDrop = action === 'drop' || action === 'dropped' || action === 'blocked' ||
                   desc.includes('dropped') || desc.includes('blocked') || desc.includes('packet dropped');
    if (!isDrop) continue;
    const srcip = a._source.data?.srcip;
    if (!srcip || isInfraIP(srcip)) continue;
    if (!dropIps.has(srcip)) dropIps.set(srcip, []);
    dropIps.get(srcip).push(a);
  }
  for (const [srcip, dropAlerts] of dropIps) {
    if (dropAlerts.length >= 5) {
      incidents.push(buildIncident(dropAlerts, 'firewall_drops', `Repeated Firewall Drops from ${srcip} (${dropAlerts.length} events)`, 'Defense Evasion', 'T1562'));
      dropAlerts.forEach(x => consumed.add(x._id));
    }
  }

  // ────────────────────────────────────────────────
  // STAGE 2: CROSS-SOURCE CORRELATION (NEW)
  // Group remaining alerts by entity. If alerts for the same entity come from
  // 2+ different sources (FortiGate + AD, Checkpoint + Exchange, etc.), create
  // a cross-source incident. This is the FortiSIEM-style correlation.
  // ────────────────────────────────────────────────
  const entityMap = new Map(); // entity_value -> [{alertIdx, source, alert}]
  for (let i = 0; i < alerts.length; i++) {
    if (consumed.has(alerts[i]._id)) continue;
    const ents = normalizeEntities(alerts[i]);
    const source = detectSource(alerts[i]);
    const mergeKeys = [
      ...ents.source_ips.filter(ip => !isInfraIP(ip)),
      ...ents.source_users,
      ...ents.hosts
    ];
    for (const val of mergeKeys) {
      if (!entityMap.has(val)) entityMap.set(val, []);
      entityMap.get(val).push({ idx: i, source, alert: alerts[i] });
    }
  }

  for (const [entity, entries] of entityMap) {
    if (entries.length < 2) continue;
    const sources = new Set(entries.map(e => e.source));
    if (sources.size < 2) continue; // Same source only — not cross-source

    // Check time window: all entries must be within 4 hours
    const times = entries.map(e => new Date(e.alert._source.timestamp).getTime());
    const minTime = Math.min(...times);
    const maxTime = Math.max(...times);
    if (maxTime - minTime > 4 * 60 * 60 * 1000) continue; // too spread out

    const alertIndices = [...new Set(entries.map(e => e.idx))];
    const crossAlerts = alertIndices.map(i => alerts[i]).filter(a => !consumed.has(a._id));
    if (crossAlerts.length < 2) continue;

    const sourceLabels = [...sources].map(s => getSourceLabel(s)).sort().join(' + ');
    incidents.push(buildIncident(
      crossAlerts,
      'cross_source',
      `Cross-source: ${entity} (${sourceLabels})`,
      'Multiple Stages',
      null,
      75
    ));
    crossAlerts.forEach(a => consumed.add(a._id));
  }

  // ────────────────────────────────────────────────
  // STAGE 3: HOST/ENDPOINT CLUSTERING
  // Group remaining alerts by Wazuh agent name within 4-hour windows.
  // Catches sparse endpoint activity that wasn't caught by targeted rules.
  // ────────────────────────────────────────────────
  const hostAlerts = new Map();
  for (let i = 0; i < alerts.length; i++) {
    if (consumed.has(alerts[i]._id)) continue;
    const ents = normalizeEntities(alerts[i]);
    for (const host of ents.hosts) {
      if (!hostAlerts.has(host)) hostAlerts.set(host, []);
      hostAlerts.get(host).push(i);
    }
  }
  for (const [host, indices] of hostAlerts) {
    if (indices.length < 2) continue;
    const sorted = indices.map(i => ({ idx: i, time: new Date(alerts[i]._source.timestamp).getTime() })).sort((a, b) => a.time - b.time);
    let windowStart = sorted[0].time;
    let windowAlerts = [sorted[0]];
    for (let k = 1; k < sorted.length; k++) {
      if (sorted[k].time - windowStart <= 4 * 60 * 60 * 1000) {
        windowAlerts.push(sorted[k]);
      } else {
        if (windowAlerts.length >= 2) {
          const cluster = windowAlerts.map(w => alerts[w.idx]);
          incidents.push(buildIncident(cluster, 'host_cluster', `Host activity: ${host}`, 'Multiple Stages', null));
          cluster.forEach(a => consumed.add(a._id));
        }
        windowStart = sorted[k].time;
        windowAlerts = [sorted[k]];
      }
    }
    if (windowAlerts.length >= 2) {
      const cluster = windowAlerts.map(w => alerts[w.idx]);
      incidents.push(buildIncident(cluster, 'host_cluster', `Host activity: ${host}`, 'Multiple Stages', null));
      cluster.forEach(a => consumed.add(a._id));
    }
  }

  // --- Endpoint Activity (remaining AD/Exchange/Windows alerts) ---
  const endpointAlerts = new Map();
  for (const a of alerts) {
    if (consumed.has(a._id)) continue;
    const src = detectSource(a);
    if (!['ad', 'exchange', 'windows'].includes(src)) continue;
    const agentName = a._source.agent?.name || 'unknown';
    if (!endpointAlerts.has(agentName)) endpointAlerts.set(agentName, []);
    endpointAlerts.get(agentName).push(a);
  }
  for (const [agentName, eAlerts] of endpointAlerts) {
    if (eAlerts.length >= 1) {
      incidents.push(buildIncident(eAlerts, 'endpoint_activity', `Endpoint Activity: ${agentName} (${eAlerts.length} alerts)`, 'Monitoring', 'unmapped'));
      eAlerts.forEach(x => consumed.add(x._id));
    }
  }

  // ────────────────────────────────────────────────
  // STAGE 4: GENERIC ENTITY CLUSTERING (LAST RESORT)
  // Union-find on remaining unconsumed alerts.
  // Merge keys = source_ips + source_users + hosts ONLY (not ents.all).
  // Max cluster size = 30. Splits if exceeded.
  // ────────────────────────────────────────────────
  const remaining = alerts.filter(a => !consumed.has(a._id));
  if (remaining.length >= 2) {
    const uf = new UnionFind();
    const entityToAlert = new Map();

    for (let i = 0; i < remaining.length; i++) {
      const ents = normalizeEntities(remaining[i]);
      const time = new Date(remaining[i]._source.timestamp).getTime();

      // Use ONLY source-level entities as merge keys (not external dest IPs)
      const mergeKeys = [
        ...ents.source_ips.filter(ip => !isInfraIP(ip)),
        ...ents.source_users,
        ...ents.hosts
      ];

      for (const val of mergeKeys) {
        if (entityToAlert.has(val)) {
          const j = entityToAlert.get(val);
          const otherTime = new Date(remaining[j]._source.timestamp).getTime();
          if (time - otherTime <= 30 * 60 * 1000) {
            uf.union(i, j);
          }
        }
        entityToAlert.set(val, i);
      }
    }

    const clusters = uf.groups().filter(g => g.length >= 2);
    for (const group of clusters) {
      let clusterAlerts = group.map(idx => remaining[idx]);

      // Split oversized clusters by time windows
      if (clusterAlerts.length > MAX_CLUSTER_SIZE) {
        clusterAlerts.sort((a, b) => new Date(a._source.timestamp) - new Date(b._source.timestamp));
        let subWindow = [clusterAlerts[0]];
        let windowStart = new Date(clusterAlerts[0]._source.timestamp).getTime();
        for (let k = 1; k < clusterAlerts.length; k++) {
          const t = new Date(clusterAlerts[k]._source.timestamp).getTime();
          if (t - windowStart <= 30 * 60 * 1000 && subWindow.length < MAX_CLUSTER_SIZE) {
            subWindow.push(clusterAlerts[k]);
          } else {
            if (subWindow.length >= 2) {
              incidents.push(buildIncident(subWindow, 'entity_cluster', `Correlated activity: ${getPrimaryEntity(subWindow)}`, 'Multiple Stages', null));
              subWindow.forEach(a => consumed.add(a._id));
            }
            subWindow = [clusterAlerts[k]];
            windowStart = t;
          }
        }
        if (subWindow.length >= 2) {
          incidents.push(buildIncident(subWindow, 'entity_cluster', `Correlated activity: ${getPrimaryEntity(subWindow)}`, 'Multiple Stages', null));
          subWindow.forEach(a => consumed.add(a._id));
        }
      } else {
        incidents.push(buildIncident(clusterAlerts, 'entity_cluster', `Correlated activity: ${getPrimaryEntity(clusterAlerts)}`, 'Multiple Stages', null));
        clusterAlerts.forEach(a => consumed.add(a._id));
      }
    }
  }

  return incidents;
}

// Helper: get the best primary entity for a cluster title
function getPrimaryEntity(alerts) {
  const allUsers = new Set();
  const allSourceIps = new Set();
  const allHosts = new Set();
  for (const a of alerts) {
    const ents = normalizeEntities(a);
    ents.source_users.forEach(u => allUsers.add(u));
    ents.source_ips.forEach(ip => { if (!isInfraIP(ip)) allSourceIps.add(ip); });
    ents.hosts.forEach(h => allHosts.add(h));
  }
  return [...allUsers][0] || [...allSourceIps][0] || [...allHosts][0] || 'unknown';
}

/* ─── Global Stats ─── */
function computeGlobalStats(alerts, incidents) {
  const ipCounts = {};
  const ruleCounts = {};
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const srcCounts = {};

  for (const a of alerts) {
    const lvl = a._source.rule?.level || 0;
    if (lvl >= 15) sevCounts.critical++;
    else if (lvl >= 11) sevCounts.high++;
    else if (lvl >= 7) sevCounts.medium++;
    else sevCounts.low++;

    const src = a._source.data?.srcip;
    if (src) ipCounts[src] = (ipCounts[src] || 0) + 1;

    const rid = a._source.rule?.id;
    if (rid) {
      ruleCounts[rid] = (ruleCounts[rid] || 0) + 1;
    }

    const source = detectSource(a);
    srcCounts[source] = (srcCounts[source] || 0) + 1;
  }

  const topIPs = Object.entries(ipCounts)
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 20);

  const topRules = Object.entries(ruleCounts)
    .map(([id, count]) => {
      const a = alerts.find(x => x._source.rule?.id === id);
      return { id, description: a?._source.rule?.description || '', count };
    })
    .sort((a, b) => b.count - a.count)
    .slice(0, 20);

  return {
    incident_id: 'GLOBAL_STATS',
    type: 'stats',
    computed_at: new Date().toISOString(),
    top_source_ips: topIPs,
    top_rules: topRules,
    severity_counts: sevCounts,
    source_breakdown: srcCounts,
    incident_count: incidents.length,
    alert_count_24h: alerts.length
  };
}

/* ─── Incident Merging Priorities ─── */
const RULE_PRIORITIES = {
  lateral_movement: 80,
  cross_source: 75,
  account_compromise: 70,
  brute_force: 60,
  recon: 50,
  firewall_drops: 40,
  host_cluster: 30,
  entity_cluster: 20,
  endpoint_activity: 10
};

/* ─── Upsert Incidents ─── */
async function upsertIncidents(incidents) {
  for (const inc of incidents) {
    try {
      let existing = null;
      const sourceIps = (inc.entities?.source_ips || []).filter(ip => !isInfraIP(ip) && !isNoiseDomainOrIp(null, ip));
      const sourceUsers = (inc.entities?.source_users || []).filter(u => u && !isNoiseUser(u));

      const shouldClauses = [];
      if (sourceIps.length > 0) {
        shouldClauses.push({ terms: { 'entities.source_ips.keyword': sourceIps } });
      }
      if (sourceUsers.length > 0) {
        shouldClauses.push({ terms: { 'entities.source_users.keyword': sourceUsers } });
      }

      // 1. Search for existing OPEN incident in 4-hour window sharing ANY source entity
      if (shouldClauses.length > 0) {
        const searchResult = await osRequest('POST', `/${INCIDENT_INDEX}/_search`, {
          size: 1,
          query: {
            bool: {
              must: [
                { term: { 'type.keyword': 'incident' } },
                { term: { 'status.keyword': 'open' } },
                { range: { last_seen: { gte: new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString() } } }
              ],
              should: shouldClauses,
              minimum_should_match: 1
            }
          }
        });
        if (searchResult.hits?.hits?.length > 0) {
          existing = searchResult.hits.hits[0];
        }
      }

      // 2. Fallback to exact rule_type + title match in 1-hour window (for alerts with no entities)
      if (!existing) {
        const titleSearch = await osRequest('POST', `/${INCIDENT_INDEX}/_search`, {
          size: 1,
          query: {
            bool: {
              must: [
                { term: { 'type.keyword': 'incident' } },
                { term: { 'status.keyword': 'open' } },
                { term: { 'rule_type.keyword': inc.rule_type } },
                { term: { 'title.keyword': inc.title } },
                { range: { last_seen: { gte: new Date(Date.now() - 1 * 60 * 60 * 1000).toISOString() } } }
              ]
            }
          }
        });
        if (titleSearch.hits?.hits?.length > 0) {
          existing = titleSearch.hits.hits[0];
        }
      }

      if (existing) {
        // Update existing incident: merge alerts, entities, sources, promote rule if higher priority
        const existingDoc = existing.hits ? existing : { _id: existing._id, _source: existing._source };
        const existingSource = existingDoc._source;
        
        const mergedIds = [...new Set([...(existingSource.alert_ids || []), ...(inc.alert_ids || [])])];
        const mergedSources = [...new Set([...(existingSource.sources || []), ...(inc.sources || [])])];
        
        const mergedIps = [...new Set([...(existingSource.entities?.ips || []), ...(inc.entities?.ips || [])])];
        const mergedUsers = [...new Set([...(existingSource.entities?.users || []), ...(inc.entities?.users || [])])];
        const mergedHosts = [...new Set([...(existingSource.entities?.hosts || []), ...(inc.entities?.hosts || [])])];
        const mergedUrls = [...new Set([...(existingSource.entities?.urls || []), ...(inc.entities?.urls || [])])];
        const mergedSourceIps = [...new Set([...(existingSource.entities?.source_ips || []), ...(inc.entities?.source_ips || [])])];
        const mergedSourceUsers = [...new Set([...(existingSource.entities?.source_users || []), ...(inc.entities?.source_users || [])])];

        const maxScore = Math.max(existingSource.severity_score || 0, inc.severity_score || 0);
        const mergedSeverity = maxScore >= 15 ? 'critical' : maxScore >= 11 ? 'high' : maxScore >= 7 ? 'medium' : 'low';

        const mergedFirstSeen = new Date(Math.min(new Date(existingSource.first_seen).getTime(), new Date(inc.first_seen).getTime())).toISOString();
        const mergedLastSeen = new Date(Math.max(new Date(existingSource.last_seen).getTime(), new Date(inc.last_seen).getTime())).toISOString();

        // Promoted incident metadata
        const existingPri = RULE_PRIORITIES[existingSource.rule_type] || 0;
        const incomingPri = RULE_PRIORITIES[inc.rule_type] || 0;
        const promote = incomingPri > existingPri;

        const finalRuleType = promote ? inc.rule_type : existingSource.rule_type;
        const finalTitle = promote ? inc.title : existingSource.title;
        const finalKillChain = promote ? inc.kill_chain_stage : existingSource.kill_chain_stage;
        const finalMitre = promote ? inc.mitre_tactic : existingSource.mitre_tactic;

        // Merge stats (top rules and severity breakdown)
        const existingTopRules = existingSource.stats?.top_rules || [];
        const incomingTopRules = inc.stats?.top_rules || [];
        const combinedRules = {};
        for (const r of [...existingTopRules, ...incomingTopRules]) {
          combinedRules[r.id] = (combinedRules[r.id] || 0) + r.count;
        }
        const mergedTopRules = Object.entries(combinedRules)
          .map(([id, count]) => {
            const match = [...existingTopRules, ...incomingTopRules].find(x => x.id === id);
            return { id, description: match?.description || '', count };
          })
          .sort((a, b) => b.count - a.count)
          .slice(0, 5);

        const existingBreakdown = existingSource.stats?.severity_breakdown || { critical: 0, high: 0, medium: 0, low: 0 };
        const incomingBreakdown = inc.stats?.severity_breakdown || { critical: 0, high: 0, medium: 0, low: 0 };
        const mergedBreakdown = {
          critical: (existingBreakdown.critical || 0) + (incomingBreakdown.critical || 0),
          high: (existingBreakdown.high || 0) + (incomingBreakdown.high || 0),
          medium: (existingBreakdown.medium || 0) + (incomingBreakdown.medium || 0),
          low: (existingBreakdown.low || 0) + (incomingBreakdown.low || 0)
        };

        const updateDoc = {
          title: finalTitle,
          rule_type: finalRuleType,
          kill_chain_stage: finalKillChain,
          mitre_tactic: finalMitre,
          alert_count: mergedIds.length,
          alert_ids: mergedIds,
          sources: mergedSources,
          entities: {
            ips: mergedIps,
            users: mergedUsers,
            hosts: mergedHosts,
            urls: mergedUrls,
            source_ips: mergedSourceIps,
            source_users: mergedSourceUsers
          },
          severity: mergedSeverity,
          severity_score: maxScore,
          first_seen: mergedFirstSeen,
          last_seen: mergedLastSeen,
          updated_at: new Date().toISOString(),
          stats: {
            top_rules: mergedTopRules,
            severity_breakdown: mergedBreakdown
          }
        };

        await osRequest('POST', `/${INCIDENT_INDEX}/_update/${existingDoc._id}`, { doc: updateDoc });
        console.log(`Merged alert into open incident ${existingDoc._id} (${finalTitle}). Sources: [${mergedSources.join(', ')}]`);
      } else {
        // Create new incident
        await osRequest('POST', `/${INCIDENT_INDEX}/_doc`, inc);
        console.log(`Created new incident: ${inc.title}. Sources: [${inc.sources.join(', ')}]`);
      }
    } catch (e) {
      console.error(`Failed to upsert incident ${inc.title}:`, e.message);
    }
  }
}

async function upsertGlobalStats(stats) {
  try {
    const existing = await osRequest('POST', `/${INCIDENT_INDEX}/_search`, {
      size: 1,
      query: { term: { incident_id: 'GLOBAL_STATS' } }
    });

    if (existing.hits?.hits?.length > 0) {
      const id = existing.hits.hits[0]._id;
      await osRequest('POST', `/${INCIDENT_INDEX}/_update/${id}`, { doc: stats });
    } else {
      await osRequest('POST', `/${INCIDENT_INDEX}/_doc`, stats);
    }
  } catch (e) {
    console.error('Failed to upsert GLOBAL_STATS:', e.message);
  }
}

/* ─── Metrics ─── */
const METRICS_FILE = '/var/soc/engine_metrics.json';
function loadMetrics() {
  try {
    if (fs.existsSync(METRICS_FILE)) return JSON.parse(fs.readFileSync(METRICS_FILE, 'utf8'));
  } catch (e) { /* ignore */ }
  return { last_cycle: null, cycle_duration_ms: null, alerts_processed: 0, incidents_created: 0, incidents_updated: 0, errors: 0, total_cycles: 0 };
}
function saveMetrics(metrics) {
  try { fs.writeFileSync(METRICS_FILE, JSON.stringify(metrics, null, 2)); } catch (e) { /* ignore */ }
}

/* ─── Suppression Check ─── */
async function isSuppressed(alert) {
  if (!redisClient) return false;
  const ruleId = alert._n.rule_id || 'unknown';
  const ip = alert._n.source_ip;
  const user = alert._n.user;
  try {
    if (ip) {
      if (await redisClient.get(`suppress:${ruleId}:${ip}`)) return true;
      if (await redisClient.get(`suppress:*:${ip}`)) return true;
    }
    if (user) {
      if (await redisClient.get(`suppress:user:${user.toLowerCase()}`)) return true;
    }
  } catch (e) { /* ignore redis errors */ }
  return false;
}

/* ─── Main Loop ─── */
let isFirstRun = true;
async function tick() {
  const cycleStart = Date.now();
  const state = loadState();
  const metrics = loadMetrics();
  const now = Date.now();

  // Startup: seed last 30 minutes. After that: strict streaming pointer.
  let since;
  if (isFirstRun) {
    since = state.lastProcessed
      ? new Date(new Date(state.lastProcessed).getTime() - 60_000).toISOString()
      : new Date(now - SLIDING_WINDOW_MIN * 60 * 1000).toISOString(); // 4h seed for sparse sources
    isFirstRun = false;
  } else {
    since = state.lastProcessed
      ? new Date(new Date(state.lastProcessed).getTime() + 1).toISOString() // strictly after last
      : new Date(now - 30 * 60 * 1000).toISOString();
  }

  console.log(`[${new Date(now).toISOString()}] Streaming alerts since ${since}...`);

  let alerts = [];
  try {
    alerts = await fetchAlerts(since);
  } catch (e) {
    console.error('Fetch alerts failed:', e.message);
    metrics.errors = (metrics.errors || 0) + 1;
    metrics.last_cycle = new Date(now).toISOString();
    saveMetrics(metrics);
    return;
  }

  if (alerts.length === 0) {
    saveState({ lastProcessed: new Date(now).toISOString() });
    metrics.last_cycle = new Date(now).toISOString();
    metrics.cycle_duration_ms = Date.now() - cycleStart;
    metrics.total_cycles = (metrics.total_cycles || 0) + 1;
    saveMetrics(metrics);
    return;
  }

  console.log(`Fetched ${alerts.length} alerts`);

  // Normalize alerts first — everything below reads from alert._n
  for (const alert of alerts) {
    normalizeAlert(alert);
  }

  // Store AD logon bindings in Redis + enrich all alerts
  for (const alert of alerts) {
    await storeEntityBindings(alert);
    await enrichFromRedis(alert);
  }

  // Check suppression — skip suppressed alerts
  const activeAlerts = [];
  for (const alert of alerts) {
    if (await isSuppressed(alert)) {
      console.log(`Suppressed alert ${alert._id} (rule=${alert._n.rule_id}, ip=${alert._n.source_ip})`);
      continue;
    }
    activeAlerts.push(alert);
  }

  // Filter out alerts with missing or invalid timestamps before processing
  const validAlerts = activeAlerts.filter(a => {
    const ts = a._source?.timestamp;
    if (!ts) return false;
    const d = new Date(ts);
    return !isNaN(d.getTime());
  });
  if (validAlerts.length < activeAlerts.length) {
    console.log(`Dropped ${activeAlerts.length - validAlerts.length} alerts with invalid timestamps`);
  }

  // Deduplicate: group alerts with identical (source_ip, rule_id, source_type)
  const dedupedAlerts = deduplicateAlerts(validAlerts);
  console.log(`Deduped ${validAlerts.length} alerts -> ${dedupedAlerts.length} unique groups`);

  const incidents = runCorrelationRules(dedupedAlerts);
  console.log(`Generated ${incidents.length} incidents (from ${dedupedAlerts.length} deduped alert groups, ${validAlerts.length} raw alerts)`);

  if (incidents.length > 0) {
    await upsertIncidents(incidents);
  }

  // Lightweight stats from new alerts only (streaming mode)
  const stats = computeGlobalStats(activeAlerts, incidents);
  await upsertGlobalStats(stats);

  // Update state
  const lastTs = alerts[alerts.length - 1]._source.timestamp;
  saveState({ lastProcessed: lastTs });

  // Update metrics
  metrics.last_cycle = new Date(now).toISOString();
  metrics.cycle_duration_ms = Date.now() - cycleStart;
  metrics.alerts_processed = (metrics.alerts_processed || 0) + activeAlerts.length;
  metrics.incidents_created = (metrics.incidents_created || 0) + incidents.filter(i => i.type === 'incident').length;
  metrics.total_cycles = (metrics.total_cycles || 0) + 1;
  saveMetrics(metrics);

  console.log(`[${new Date().toISOString()}] Done. Next poll in ${POLL_INTERVAL_MS/1000}s`);
}

/* ─── Startup ─── */
console.log('DAAC SOC Correlation Engine starting...');

(async () => {
  await connectRedis();
  tick().catch(e => console.error('Initial tick failed:', e));
  setInterval(() => {
    tick().catch(e => console.error('Tick failed:', e));
  }, POLL_INTERVAL_MS);
})();
