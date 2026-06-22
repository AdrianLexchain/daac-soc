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
      // Check DSIEM health
      const health = await exec(conn, 'curl -s http://localhost:8082/health 2>/dev/null');
      console.log('=== DSIEM HEALTH ===');
      console.log(health.stdout);

      // Check alarm types from last 3 minutes
      const ts = Math.floor(Date.now()/1000) - 180;
      const alarms = await exec(conn, `curl -sk -u admin:admin 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"started_at":{"gte":${ts}}}},"aggs":{"by_title":{"terms":{"field":"title.keyword","size":20}},"by_kingdom":{"terms":{"field":"kingdom.keyword","size":10}},"by_category":{"terms":{"field":"category.keyword","size":10}}}}'`);
      console.log('\n=== ALARM DIVERSITY (last 3 min) ===');
      console.log(alarms.stdout);

      // Check total alarms count
      const total = await exec(conn, `curl -sk -u admin:admin 'https://localhost:9200/siem_alarms-*/_count?pretty'`);
      console.log('\n=== TOTAL ALARMS ===');
      console.log(total.stdout);

      // Check DSIEM logs for directive activity
      const logs = await exec(conn, 'docker logs --tail 30 dsiem 2>&1');
      console.log('\n=== DSIEM LOGS (last 30) ===');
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
