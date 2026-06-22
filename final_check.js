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

async function final() {
  const conn = new Client();
  conn.on('ready', async () => {
    try {
      // Current DSIEM state
      const logs = await exec(conn, 'docker logs --tail 50 dsiem 2>&1');
      const watchdog = logs.stdout.split('\n').filter(l => l.includes('directives (in-use'));
      console.log('=== DSIEM ACTIVITY ===');
      console.log(watchdog.slice(-3).join('\n'));

      // All unique alarm types with counts
      console.log('\n=== FULL ALARM DIVERSITY ===');
      const agg = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}}}}'`);
      console.log(agg.stdout);

      // Alarms from the last 10 minutes only (new ones)
      console.log('\n=== NEW ALARMS (last 10 min) ===');
      const ts = Math.floor(Date.now()/1000) - 600;
      const newAlarms = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":10,"sort":[{"started_at":"desc"}],"query":{"range":{"started_at":{"gte":${ts}}}},"_source":["title","kingdom","category","risk","started_at"]}'`);
      console.log(newAlarms.stdout);

      // Total alarm count
      const total = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_count?pretty'`);
      console.log('\n=== TOTAL ===');
      console.log(total.stdout);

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
final();
