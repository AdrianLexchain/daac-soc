const { Client } = require('ssh2');
const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';
const AUTH = 'admin:SecretPassword';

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
      // Plugin SID distribution in siem_events (last 10 min)
      console.log('=== SIEM EVENTS: Plugin SID distribution (last 10 min) ===');
      const evts = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_events/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"@timestamp":{"gte":"now-10m"}}},"aggs":{"by_plugin_id":{"terms":{"field":"plugin_id","size":10}},"by_plugin_sid":{"terms":{"field":"plugin_sid","size":20}},"by_source":{"terms":{"field":"source.keyword","size":10}}}}'`);
      console.log(evts.stdout);

      // Alarm title distribution (last 30 min, after restart)
      console.log('\n=== ALARM TITLES (since DSIEM restart) ===');
      const agg = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"started_at":{"gte":${Math.floor(Date.now()/1000)-1800}}}},"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}},"kingdoms":{"terms":{"field":"kingdom.keyword","size":10}},"categories":{"terms":{"field":"category.keyword","size":10}}}}'`);
      console.log(agg.stdout);

      // Sample recent siem events
      console.log('\n=== SAMPLE SIEM EVENTS (last 5) ===');
      const sample = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_events/_search?pretty' -H 'Content-Type: application/json' -d '{"size":5,"sort":[{"@timestamp":"desc"}],"_source":["title","source","plugin_id","plugin_sid","url","action","subtype"]}'`);
      console.log(sample.stdout);

      // Check alarm-shipper index for new alarms
      console.log('\n=== NEWEST ALARMS (last 5) ===');
      const newAlarms = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":5,"sort":[{"started_at":"desc"}],"_source":["title","kingdom","category","risk","status","started_at"]}'`);
      console.log(newAlarms.stdout);

      // DSIEM log tail
      console.log('\n=== DSIEM STATUS ===');
      const logs = await exec(conn, 'docker logs --tail 5 dsiem 2>&1');
      console.log(logs.stdout);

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
      serverHostKey: ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa']
    }
  });
}
check();
