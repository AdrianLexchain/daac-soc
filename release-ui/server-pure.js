const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const url = require('url');
const redis = require('redis');

const PORT = 8080;
const PUBLIC_DIR = path.join(__dirname, 'dist');
const STATE_FILE = '/var/soc/incident_state.json';
const ENGINE_STATE_FILE = '/var/soc/engine_state.json';
const METRICS_FILE = '/var/soc/engine_metrics.json';

const OPENSEARCH_HOST = process.env.OPENSEARCH_HOST || 'single-node-wazuh.indexer-1';
const OPENSEARCH_PORT = parseInt(process.env.OPENSEARCH_PORT, 10) || 9200;
const OPENSEARCH_AUTH = process.env.OPENSEARCH_AUTH || 'Basic c29jLXJlYWRlcjpTb2NSZWFkZXIyMDI2IQ==';
const OPENSEARCH_WRITER_AUTH = process.env.OPENSEARCH_WRITER_AUTH || 'Basic c29jLXdyaXRlcjpTb2NXcml0ZXIyMDI2IQ==';

const REDIS_URL = process.env.REDIS_URL || 'redis://soc-redis:6379';
let redisClient = null;

/* ─── Rate Limiting ─── */
const RATE_LIMIT_WINDOW_MS = 60_000; // 1 minute window
const RATE_LIMIT_MAX = 120; // 120 requests per minute per IP
const rateLimitMap = new Map(); // ip -> { count, resetTime }

function checkRateLimit(req, res) {
  const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const entry = rateLimitMap.get(clientIp);

  if (!entry || now > entry.resetTime) {
    rateLimitMap.set(clientIp, { count: 1, resetTime: now + RATE_LIMIT_WINDOW_MS });
    return true;
  }

  entry.count++;
  if (entry.count > RATE_LIMIT_MAX) {
    res.writeHead(429, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Too Many Requests', retry_after: Math.ceil((entry.resetTime - now) / 1000) }));
    return false;
  }
  return true;
}

/* ─── Basic Auth ─── */
const AUTH_USER = process.env.SOC_USER || 'soc-admin';
const AUTH_PASS = process.env.SOC_PASSWORD || 'SocAdmin2026!';

function checkAuth(req, res) {
  const auth = req.headers['authorization'];
  if (!auth || !auth.startsWith('Basic ')) {
    res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="DAAC SOC"', 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Authentication required' }));
    return false;
  }
  const decoded = Buffer.from(auth.slice(6), 'base64').toString('utf8');
  const [user, pass] = decoded.split(':');
  if (user !== AUTH_USER || pass !== AUTH_PASS) {
    res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="DAAC SOC"', 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Invalid credentials' }));
    return false;
  }
  return true;
}

/* ─── Redis Client ─── */
async function connectRedis() {
  try {
    redisClient = redis.createClient({ url: REDIS_URL });
    redisClient.on('error', err => console.error('Redis error:', err.message));
    await redisClient.connect();
    console.log('Server connected to Redis at', REDIS_URL);
  } catch (e) {
    console.error('Redis connection failed:', e.message);
    redisClient = null;
  }
}

/* ─── CORS Helpers ─── */
function setCors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
}

function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

/* ─── OpenSearch Request Helper ─── */
function osRequest(method, path, body, auth) {
  return new Promise((resolve, reject) => {
    const options = {
      hostname: OPENSEARCH_HOST,
      port: OPENSEARCH_PORT,
      path,
      method,
      headers: {
        'Authorization': auth || OPENSEARCH_WRITER_AUTH,
        'Content-Type': 'application/json',
        'Host': `${OPENSEARCH_HOST}:${OPENSEARCH_PORT}`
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

function serveFile(res, filePath, statusCode = 200) {
  const ext = path.extname(filePath).toLowerCase();
  const mimeTypes = {
    '.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css',
    '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg',
    '.gif': 'image/gif', '.svg': 'image/svg+xml', '.ico': 'image/x-icon'
  };
  const contentType = mimeTypes[ext] || 'application/octet-stream';

  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
      return;
    }
    res.writeHead(statusCode, {
      'Content-Type': contentType,
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    });
    res.end(data);
  });
}

/* ─── Body Parser ─── */
function readBody(req) {
  return new Promise((resolve) => {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      try { resolve(JSON.parse(body)); }
      catch (e) { resolve({}); }
    });
  });
}

/* ─── PATCH /api/incidents/:id ─── */
async function handlePatchIncident(req, res, incidentId) {
  const body = await readBody(req);
  const updateDoc = {};
  if (body.status !== undefined) updateDoc.status = body.status;
  if (body.analyst_notes !== undefined) updateDoc.analyst_notes = body.analyst_notes;
  if (body.severity !== undefined) updateDoc.severity = body.severity;
  if (body.resolution !== undefined) updateDoc.resolution = body.resolution;
  if (Object.keys(updateDoc).length === 0) {
    return sendJson(res, 400, { error: 'No valid fields to update. Expected: status, analyst_notes, severity, resolution' });
  }
  updateDoc.updated_at = new Date().toISOString();

  try {
    const result = await osRequest('POST', `/soc-incidents/_update/${incidentId}`, { doc: updateDoc });
    if (result.error) {
      return sendJson(res, 502, { error: 'OpenSearch update failed', details: result.error });
    }
    sendJson(res, 200, { ok: true, updated: updateDoc });
  } catch (e) {
    console.error('PATCH incident failed:', e.message);
    sendJson(res, 500, { error: 'Update failed', message: e.message });
  }
}

/* ─── POST /api/incidents/:id/suppress ─── */
async function handleSuppress(req, res, incidentId) {
  if (!redisClient) {
    return sendJson(res, 503, { error: 'Redis unavailable' });
  }
  try {
    // Fetch incident to get suppression pattern
    const incident = await osRequest('GET', `/soc-incidents/_doc/${incidentId}`);
    if (!incident.found) {
      return sendJson(res, 404, { error: 'Incident not found' });
    }
    const source = incident._source;
    const suppressPatterns = [];

    // Store suppression by source_ips
    for (const ip of (source.entities?.source_ips || [])) {
      for (const ruleId of (source.alert_ids || []).map(id => id.split('_')[0]).filter(Boolean)) {
        const key = `suppress:${ruleId}:${ip}`;
        await redisClient.setEx(key, 7 * 24 * 60 * 60, '1'); // 7 days
        suppressPatterns.push(key);
      }
      // Also suppress by IP alone for broader coverage
      const ipKey = `suppress:*:${ip}`;
      await redisClient.setEx(ipKey, 7 * 24 * 60 * 60, '1');
      suppressPatterns.push(ipKey);
    }

    // Also suppress by source_users
    for (const user of (source.entities?.source_users || [])) {
      const userKey = `suppress:user:${user.toLowerCase()}`;
      await redisClient.setEx(userKey, 7 * 24 * 60 * 60, '1');
      suppressPatterns.push(userKey);
    }

    // Mark incident as closed/FP
    await osRequest('POST', `/soc-incidents/_update/${incidentId}`, {
      doc: { status: 'closed', resolution: 'false_positive', analyst_notes: 'Suppressed by analyst', updated_at: new Date().toISOString() }
    });

    sendJson(res, 200, { ok: true, suppressed: suppressPatterns.length, patterns: suppressPatterns });
  } catch (e) {
    console.error('Suppress failed:', e.message);
    sendJson(res, 500, { error: 'Suppress failed', message: e.message });
  }
}

/* ─── GET /health ─── */
async function handleHealth(req, res) {
  const engineState = (() => { try { return JSON.parse(fs.readFileSync(ENGINE_STATE_FILE, 'utf8')); } catch (e) { return {}; } })();
  const metrics = (() => { try { return JSON.parse(fs.readFileSync(METRICS_FILE, 'utf8')); } catch (e) { return {}; } })();

  // Check pro-engine health
  let proEngineHealth = { status: 'unreachable' };
  try {
    const proEngineAddr = process.env.PRO_ENGINE_ADDR || 'http://pro-engine:8081';
    proEngineHealth = await new Promise((resolve) => {
      http.get(`${proEngineAddr}/health`, { timeout: 3000 }, (r) => {
        let d = '';
        r.on('data', c => d += c);
        r.on('end', () => {
          try { resolve(JSON.parse(d)); } catch(e) { resolve({ status: 'parse_error' }); }
        });
      }).on('error', () => resolve({ status: 'unreachable' }));
    });
  } catch(e) { /* keep default */ }

  // Check DSIEM health
  let dsiemHealth = { status: 'unreachable' };
  try {
    const dsiemAddr = process.env.DSIEM_ADDR || 'http://dsiem:8080';
    dsiemHealth = await new Promise((resolve) => {
      http.get(`${dsiemAddr}/server-status`, { timeout: 3000 }, (r) => {
        resolve({ status: r.statusCode === 200 ? 'ok' : `http_${r.statusCode}` });
      }).on('error', () => resolve({ status: 'unreachable' }));
    });
  } catch(e) { /* keep default */ }

  const health = {
    status: 'ok',
    uptime_seconds: process.uptime(),
    server: {
      pid: process.pid,
      memory_mb: Math.round(process.memoryUsage().rss / 1024 / 1024)
    },
    engine: {
      last_processed: engineState.lastProcessed || null,
      redis_connected: redisClient !== null && redisClient.isReady
    },
    metrics: {
      last_cycle: metrics.last_cycle || null,
      cycle_duration_ms: metrics.cycle_duration_ms || null,
      alerts_processed: metrics.alerts_processed || 0,
      incidents_created: metrics.incidents_created || 0,
      incidents_updated: metrics.incidents_updated || 0,
      errors: metrics.errors || 0
    },
    pro_engine: proEngineHealth,
    dsiem: dsiemHealth
  };
  sendJson(res, 200, health);
}

/* ─── Timestamp Sanitizer ─── */
const FALLBACK_TS = '1970-01-01T00:00:00.000Z';
function sanitizeTimestamps(obj) {
  if (!obj || typeof obj !== 'object') return;
  if (Array.isArray(obj)) {
    for (const item of obj) sanitizeTimestamps(item);
    return;
  }
  for (const key of Object.keys(obj)) {
    const val = obj[key];
    if ((key === 'timestamp' || key === 'first_seen' || key === 'last_seen') && (val === null || val === undefined)) {
      obj[key] = FALLBACK_TS;
    } else if ((key === 'timestamp' || key === 'first_seen' || key === 'last_seen') && typeof val === 'string') {
      const d = new Date(val);
      if (isNaN(d.getTime())) obj[key] = FALLBACK_TS;
    } else if (typeof val === 'object') {
      sanitizeTimestamps(val);
    }
  }
}

/* ─── Proxy to OpenSearch (for all other /api/*) ─── */
function proxyToOpenSearch(req, res) {
  const targetPath = req.url.replace(/^\/api/, '');
  const isIncidentQuery = targetPath.includes('soc-incidents');
  const opensearchAuth = isIncidentQuery ? OPENSEARCH_WRITER_AUTH : OPENSEARCH_AUTH;

  const options = {
    hostname: OPENSEARCH_HOST,
    port: OPENSEARCH_PORT,
    path: targetPath,
    method: req.method,
    headers: {
      ...req.headers,
      'Authorization': opensearchAuth,
      'Host': `${OPENSEARCH_HOST}:${OPENSEARCH_PORT}`
    },
    rejectUnauthorized: false
  };
  delete options.headers['origin'];
  delete options.headers['host'];

  const proxyReq = https.request(options, (proxyRes) => {
    let body = '';
    proxyRes.on('data', chunk => body += chunk);
    proxyRes.on('end', () => {
      try {
        const data = JSON.parse(body);
        sanitizeTimestamps(data);
        const safeBody = JSON.stringify(data);
        res.writeHead(proxyRes.statusCode, {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization'
        });
        res.end(safeBody);
      } catch (e) {
        // Not JSON (e.g., stream or binary) — pass through as-is
        res.writeHead(proxyRes.statusCode, {
          ...proxyRes.headers,
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization'
        });
        res.end(body);
      }
    });
  });

  proxyReq.on('error', (err) => {
    console.error('Proxy error:', err.message);
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Proxy error', message: err.message }));
  });

  req.pipe(proxyReq);
}

/* ─── State endpoint (/api-state/*) ─── */
function handleState(req, res) {
  setCors(res);
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  if (req.method === 'GET') {
    if (!fs.existsSync(STATE_FILE)) return sendJson(res, 200, {});
    fs.readFile(STATE_FILE, (err, data) => sendJson(res, 200, err ? {} : JSON.parse(data)));
    return;
  }

  if (req.method === 'PUT') {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      fs.writeFile(STATE_FILE, body, (err) => {
        sendJson(res, err ? 500 : 200, err ? { error: 'Write failed' } : { ok: true });
      });
    });
    return;
  }
  res.writeHead(405); res.end('Method not allowed');
}

/* ─── Router ─── */
const server = http.createServer((req, res) => {
  const reqUrl = req.url;

  // OPTIONS preflight
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    });
    res.end();
    return;
  }

  // Auth-required routes
  const needsAuth = reqUrl === '/health' || reqUrl.startsWith('/api/') || reqUrl.startsWith('/api-state/');
  if (needsAuth && !checkAuth(req, res)) return;

  // Health endpoint
  if (reqUrl === '/health') {
    handleHealth(req, res);
    return;
  }

  // API routes
  if (reqUrl.startsWith('/api/')) {
    // PATCH /api/incidents/:id
    const patchMatch = reqUrl.match(/^\/api\/incidents\/([^\/]+)$/);
    if (patchMatch && req.method === 'PATCH') {
      handlePatchIncident(req, res, patchMatch[1]);
      return;
    }

    // POST /api/incidents/:id/suppress
    const suppressMatch = reqUrl.match(/^\/api\/incidents\/([^\/]+)\/suppress$/);
    if (suppressMatch && req.method === 'POST') {
      handleSuppress(req, res, suppressMatch[1]);
      return;
    }

    // Everything else -> proxy to OpenSearch
    proxyToOpenSearch(req, res);
    return;
  }

  // State endpoint
  if (reqUrl.startsWith('/api-state/')) {
    handleState(req, res);
    return;
  }

  // Static files (React dashboard) — also protected by auth
  if (!checkAuth(req, res)) return;
  const urlPath = reqUrl === '/' ? 'index.html' : reqUrl.replace(/^\//, '');
  let filePath = path.join(PUBLIC_DIR, urlPath);
  if (!path.extname(filePath)) filePath += '.html';

  fs.access(filePath, fs.constants.F_OK, (err) => {
    if (err) serveFile(res, path.join(PUBLIC_DIR, 'index.html'));
    else serveFile(res, filePath);
  });
});

server.listen(PORT, () => {
  console.log(`DAAC SOC UI running on port ${PORT}`);
});

connectRedis();
