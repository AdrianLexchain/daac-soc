/**
 * Dev seed script — generates realistic Wazuh alerts for local testing.
 *
 * Prerequisites:
 *   1. docker-compose up -d   (starts OpenSearch + Redis)
 *   2. node dev/seed.js       (this script)
 *
 * It creates wazuh-alerts-* index and bulk-inserts mock documents.
 */
const http = require('http');

const HOST = process.env.OPENSEARCH_HOST || 'localhost';
const PORT = parseInt(process.env.OPENSEARCH_PORT, 10) || 9200;

const AGENTS = [
  { name: 'DSI-DC1', id: '001' },
  { name: 'DSI-DC2', id: '002' },
  { name: 'DSIEXCH1', id: '003' },
  { name: 'DSIEXCH2', id: '004' },
  { name: 'PC-ACCOUNTING-01', id: '005' },
  { name: 'PC-HR-02', id: '006' },
  { name: 'SRV-FILE-01', id: '007' },
];

const USERS = [
  'STANISLAV.MIHALACHI', 'TATIANA.DIMITROVA', 'ION.POPESCU',
  'MARIA.IONESCU', 'ANDREI.RUSU', 'ELENA.DUMITRU',
  'admin', 'guest', 'testuser', 'service_account',
];

const INTERNAL_IPS = [
  '192.168.0.10', '192.168.0.25', '192.168.0.169',
  '192.168.1.15', '192.168.1.42', '192.168.2.8',
  '10.0.0.5', '10.0.0.12', '10.0.1.20',
];

const EXTERNAL_IPS = [
  '185.220.101.42', '45.142.212.100', '188.40.232.234',
  '91.219.236.166', '203.0.113.5', '198.51.100.7',
  '44.192.202.104', '209.221.249.49',
];

const HOSTS = [
  'overbridgenet.com', 'malware-c2.ru', 'phishing-link.xyz',
  'bad-actor.net', 'suspicious-domain.info', 'exfil-host.com',
];

const CATEGORIES = [
  { cat: '99', desc: 'Potentially Unwanted Program' },
  { cat: '61', desc: 'Phishing' },
  { cat: '26', desc: 'Malicious Websites' },
  { cat: '42', desc: 'Adult/Mature Content' },
];

function rand(arr) { return arr[Math.floor(Math.random() * arr.length)]; }
function randInt(min, max) { return Math.floor(Math.random() * (max - min + 1)) + min; }
function iso(ts) { return new Date(ts).toISOString(); }

function makeFortigate(ts) {
  const a = rand(AGENTS.filter(x => !x.name.startsWith('DSI')));
  const user = rand(USERS);
  const src = rand(INTERNAL_IPS);
  const dst = rand(EXTERNAL_IPS);
  const h = rand(HOSTS);
  const c = rand(CATEGORIES);
  return {
    agent: { name: a.name, id: a.id },
    manager: { name: 'wazuh.manager' },
    data: {
      srcip: src, dstip: dst, dstport: '443', srcport: String(randInt(40000, 65000)),
      hostname: h, url: `https://${h}/`, user,
      proto: '6', service: 'HTTPS', action: 'blocked',
      cat: c.cat, catdesc: c.desc,
      eventtype: 'ftgd_blk', logid: '0316013056',
      rcvdbyte: '0', sentbyte: String(randInt(100, 5000)),
    },
    rule: {
      id: '100114',
      description: 'FortiGate: URL blocked — denied category in policy.',
      level: randInt(4, 8), firedtimes: randInt(1, 500),
      groups: ['local', 'syslog'],
      mitre: { technique: ['Web Protocols'], id: ['T1071.001'], tactic: ['Command and Control'] },
    },
    decoder: { name: 'fortigate-firewall-v6' },
    full_log: `devid=FGT60FTK20020380 user=${user} srcip=${src} dstip=${dst} url=https://${h}/ action=blocked catdesc="${c.desc}"`,
    input: { type: 'log' },
    '@timestamp': iso(ts),
    location: '192.168.200.25',
    id: `${ts.getTime()}.${randInt(100000, 999999)}`,
    timestamp: iso(ts),
  };
}

function makeWindowsLogin(ts, success) {
  const a = rand(AGENTS.filter(x => x.name.startsWith('DSI')));
  const user = rand(USERS);
  const src = rand(INTERNAL_IPS.concat(EXTERNAL_IPS));
  const eventID = success ? '4624' : '4625';
  const sub = success ? '0x0' : '0xc000006d';
  const logon = String(randInt(2, 10));
  return {
    agent: { name: a.name, id: a.id },
    manager: { name: 'wazuh.manager' },
    data: {
      win: {
        eventdata: {
          IpAddress: src,
          TargetUserName: user,
          LogonType: logon,
          SubStatus: sub,
          Status: success ? '0x0' : '0xc000006d',
          FailureReason: success ? '%%2304' : '%%2313',
        },
        system: {
          eventID,
          computer: `${a.name}.daac.local`,
          channel: 'Security',
        },
      },
    },
    rule: {
      id: success ? '60204' : '60205',
      description: success ? 'Windows: Logon success.' : 'Windows: Logon failure.',
      level: success ? 3 : 5,
      firedtimes: randInt(1, 200),
      groups: ['windows', 'windows_security', 'authentication_success'],
    },
    decoder: { name: 'json' },
    full_log: `{"win":{"system":{"eventID":"${eventID}"},"eventdata":{"TargetUserName":"${user}","IpAddress":"${src}","LogonType":"${logon}"}}}`,
    input: { type: 'log' },
    '@timestamp': iso(ts),
    location: 'EventChannel',
    id: `${ts.getTime()}.${randInt(100000, 999999)}`,
    timestamp: iso(ts),
  };
}

function makeSyscheck(ts) {
  const a = rand(AGENTS);
  return {
    agent: { name: a.name, id: a.id },
    manager: { name: 'wazuh.manager' },
    syscheck: {
      path: 'C:\\Windows\\System32\\drivers\\etc\\hosts',
      md5_after: 'd41d8cd98f00b204e9800998ecf8427e',
      sha256_after: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      event: 'modified',
    },
    rule: {
      id: '550', description: 'Integrity checksum changed.',
      level: 7, firedtimes: randInt(1, 50),
      groups: ['ossec', 'syscheck', 'syscheck_entry_modified', 'syscheck_file'],
    },
    decoder: { name: 'syscheck_integrity_changed' },
    full_log: `File 'C:\\Windows\\System32\\drivers\\etc\\hosts' modified`,
    input: { type: 'log' },
    '@timestamp': iso(ts),
    location: 'syscheck',
    id: `${ts.getTime()}.${randInt(100000, 999999)}`,
    timestamp: iso(ts),
  };
}

function makeIntrusion(ts) {
  const a = rand(AGENTS);
  const src = rand(EXTERNAL_IPS);
  const dst = rand(INTERNAL_IPS);
  return {
    agent: { name: a.name, id: a.id },
    manager: { name: 'wazuh.manager' },
    data: {
      srcip: src, dstip: dst, dstport: '443', srcport: String(randInt(40000, 65000)),
      attack: 'SQL Injection', severity: 'high', msg: 'Attack detected by IPS engine',
    },
    rule: {
      id: '100113', description: 'FortiGate: Intrusion prevention detected.',
      level: 8, firedtimes: randInt(1, 100),
      groups: ['local', 'syslog'],
      mitre: { technique: ['Exploit Public-Facing Application'], id: ['T1190'], tactic: ['Initial Access'] },
    },
    decoder: { name: 'fortigate-firewall-v6' },
    full_log: `attack="SQL Injection" srcip=${src} dstip=${dst} severity=high`,
    input: { type: 'log' },
    '@timestamp': iso(ts),
    location: '192.168.200.25',
    id: `${ts.getTime()}.${randInt(100000, 999999)}`,
    timestamp: iso(ts),
  };
}

function bulkLine(index, doc) {
  const action = JSON.stringify({ index: { _index: index } });
  return action + '\n' + JSON.stringify(doc) + '\n';
}

async function bulkInsert(body) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: HOST, port: PORT, method: 'POST',
      path: '/_bulk?refresh=wait_for',
      headers: { 'Content-Type': 'application/x-ndjson', 'Content-Length': Buffer.byteLength(body) },
    }, res => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        const json = JSON.parse(data);
        if (json.errors) {
          const first = json.items.find(i => i.index && i.index.error);
          if (first) console.error('Bulk error:', first.index.error);
        }
        resolve(json);
      });
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

async function seed() {
  const now = new Date();
  const indexName = `wazuh-alerts-4.x-${now.getFullYear()}.${String(now.getMonth() + 1).padStart(2, '0')}.${String(now.getDate()).padStart(2, '0')}`;

  let body = '';
  let count = 0;

  // FortiGate URL blocked (200)
  for (let i = 0; i < 200; i++) {
    const ts = new Date(now.getTime() - randInt(0, 240 * 60 * 1000)); // last 4h
    body += bulkLine(indexName, makeFortigate(ts));
    count++;
  }

  // Windows failed logon (50)
  for (let i = 0; i < 50; i++) {
    const ts = new Date(now.getTime() - randInt(0, 240 * 60 * 1000));
    body += bulkLine(indexName, makeWindowsLogin(ts, false));
    count++;
  }

  // Windows success logon (30)
  for (let i = 0; i < 30; i++) {
    const ts = new Date(now.getTime() - randInt(0, 240 * 60 * 1000));
    body += bulkLine(indexName, makeWindowsLogin(ts, true));
    count++;
  }

  // Intrusion prevention (20)
  for (let i = 0; i < 20; i++) {
    const ts = new Date(now.getTime() - randInt(0, 240 * 60 * 1000));
    body += bulkLine(indexName, makeIntrusion(ts));
    count++;
  }

  // Syscheck (10)
  for (let i = 0; i < 10; i++) {
    const ts = new Date(now.getTime() - randInt(0, 240 * 60 * 1000));
    body += bulkLine(indexName, makeSyscheck(ts));
    count++;
  }

  await bulkInsert(body);
  console.log(`Inserted ${count} mock alerts into ${indexName}`);
}

seed().catch(console.error);
