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
      // Full alarm diversity
      console.log('=== FULL ALARM DIVERSITY ===');
      const agg = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}},"kingdoms":{"terms":{"field":"kingdom.keyword","size":10}},"categories":{"terms":{"field":"category.keyword","size":10}}}}'`);
      console.log(agg.stdout);

      // Newest 10 alarms
      console.log('\n=== 10 NEWEST ALARMS ===');
      const latest = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":10,"sort":[{"started_at":"desc"}],"_source":["title","kingdom","category","risk","started_at","status"]}'`);
      console.log(latest.stdout);

      // Total count
      const total = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_count?pretty'`);
      console.log('\n=== TOTAL ===');
      console.log(total.stdout);

      // DSIEM state
      const logs = await exec(conn, 'docker logs --tail 5 dsiem 2>&1');
      console.log('\n=== DSIEM STATE ===');
      console.log(logs.stdout);

      // Shipper state
      const sLogs = await exec(conn, 'docker logs --tail 10 alarm-shipper 2>&1');
      console.log('\n=== SHIPPER STATE ===');
      console.log(sLogs.stdout);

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
