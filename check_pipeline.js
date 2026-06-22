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
      // 1. Check alarm-shipper logs
      console.log('=== ALARM-SHIPPER LOGS ===');
      const shipper = await exec(conn, 'docker logs --tail 20 alarm-shipper 2>&1');
      console.log(shipper.stdout || shipper.stderr);

      // 2. Check DSIEM log files content (what alarm-shipper watches)
      console.log('\n=== DSIEM LOG FILES (inside volume) ===');
      const logFiles = await exec(conn, 'docker exec alarm-shipper ls -la /dsiem/logs/ 2>/dev/null');
      console.log(logFiles.stdout || logFiles.stderr);

      // 3. Check if DSIEM is actually writing to the log volume
      console.log('\n=== DSIEM WRITING TO VOLUME? ===');
      const dsiemLogCheck = await exec(conn, 'docker exec dsiem ls -la /dsiem/logs/ 2>/dev/null');
      console.log(dsiemLogCheck.stdout || dsiemLogCheck.stderr);

      // 4. All alarm types currently in OpenSearch
      console.log('\n=== ALL ALARM TYPES IN OPENSEARCH ===');
      const allAlarms = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}},"total":{"value_count":{"field":"title.keyword"}}}}'`);
      console.log(allAlarms.stdout);

      // 5. Check if new alarms exist in OpenSearch (from last 30 min)
      console.log('\n=== ALARMS FROM LAST 30 MIN ===');
      const ts = Math.floor(Date.now()/1000) - 1800;
      const recent = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":5,"sort":[{"started_at":"desc"}],"query":{"range":{"started_at":{"gte":${ts}}}},"_source":["title","kingdom","category","risk","started_at","status"]}'`);
      console.log(recent.stdout);

      // 6. DSIEM current state
      console.log('\n=== DSIEM CURRENT STATE ===');
      const dsiemLogs = await exec(conn, 'docker logs --tail 10 dsiem 2>&1');
      const relevant = dsiemLogs.stdout.split('\n').filter(l => l.includes('directives') || l.includes('alarm'));
      console.log(relevant.join('\n'));

      // 7. Check DSIEM health endpoint
      const health = await exec(conn, 'curl -s http://localhost:8082/health 2>/dev/null');
      console.log('\nDSIEM health:', health.stdout);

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
