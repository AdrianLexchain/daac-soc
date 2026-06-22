const { Client } = require('ssh2');
const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';

function exec(conn, cmd, timeout = 60000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timeout')), timeout);
    conn.exec(cmd, (err, stream) => {
      if (err) { clearTimeout(t); return reject(err); }
      let stdout = '', stderr = '';
      stream.on('data', d => stdout += d.toString());
      stream.stderr.on('data', d => stderr += d.toString());
      stream.on('close', code => { clearTimeout(t); resolve({ stdout: stdout.trim(), stderr: stderr.trim(), code }); });
    });
  });
}

async function check() {
  const conn = new Client();
  conn.on('ready', async () => {
    try {
      // Check siem_events to see what plugin_sid values pro-engine is assigning
      console.log('=== SIEM EVENTS: Plugin SID distribution ===');
      const evts = await exec(conn, `curl -sk -u admin:admin 'https://localhost:9200/siem_events/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"@timestamp":{"gte":"now-10m"}}},"aggs":{"by_plugin_sid":{"terms":{"field":"plugin_sid","size":20}},"by_source":{"terms":{"field":"source.keyword","size":10}}}}'`);
      console.log(evts.stdout);

      // Check recent alarms
      console.log('\n=== RECENT ALARMS (last 10 min) ===');
      const alarms = await exec(conn, `curl -sk -u admin:admin 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":5,"sort":[{"started_at":"desc"}],"_source":["title","kingdom","category","risk","started_at"]}'`);
      console.log(alarms.stdout);

      // Check alarm title aggregation
      console.log('\n=== ALARM TITLE DISTRIBUTION (last 10 min) ===');
      const agg = await exec(conn, `curl -sk -u admin:admin 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"started_at":{"gte":${Math.floor(Date.now()/1000)-600}}}},"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}}}}'`);
      console.log(agg.stdout);

      // Check pro-engine siem_events plugin_id distribution
      console.log('\n=== SAMPLE SIEM EVENTS ===');
      const sample = await exec(conn, `curl -sk -u admin:admin 'https://localhost:9200/siem_events/_search?pretty' -H 'Content-Type: application/json' -d '{"size":5,"sort":[{"@timestamp":"desc"}],"_source":["title","source","plugin_id","plugin_sid","url","action"]}'`);
      console.log(sample.stdout);

    } catch (e) {
      console.error('ERROR:', e.message);
    }
    conn.end();
  });

  conn.on('error', e => console.error('SSH Error:', e.message));
  conn.connect({
    host: HOST, port: 22, username: USER, password: PASS, readyTimeout: 15000,
    algorithms: {
      kex: ['ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521', 'diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha256'],
      serverHostKey: ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'ssh-rsa']
    }
  });
}
check();
