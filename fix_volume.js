const { Client } = require('ssh2');
const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';
const AUTH = 'admin:SecretPassword';

function exec(conn, cmd, timeout = 120000) {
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

async function fix() {
  const conn = new Client();
  conn.on('ready', async () => {
    try {
      // Stop and remove DSIEM with wrong volume
      console.log('[1/4] Stopping DSIEM...');
      await exec(conn, 'docker stop dsiem && docker rm dsiem');
      console.log('  Done.\n');

      // Start DSIEM with the CORRECT volume (single-node_dsiem-logs)
      console.log('[2/4] Starting DSIEM with correct volume (single-node_dsiem-logs)...');
      const startCmd = 'docker run -d --name dsiem --network single-node_default --restart unless-stopped -e ES_ADDR=https://wazuh.indexer:9200 -e ES_USER=admin -e ES_PASS=SecretPassword -e WEB_ES_ADDR=https://wazuh.indexer:9200 -e WEB_KBN_ADDR=https://wazuh.dashboard:5601 -v single-node_dsiem-logs:/dsiem/logs dsiem:latest';
      const start = await exec(conn, startCmd);
      console.log('  ' + (start.stdout || start.stderr));

      await new Promise(r => setTimeout(r, 10000));

      // Verify DSIEM is running and writing to shared volume
      console.log('\n[3/4] Verifying shared volume...');
      const dsiemFiles = await exec(conn, 'docker exec dsiem ls -la /dsiem/logs/ 2>/dev/null');
      console.log('  DSIEM sees:', dsiemFiles.stdout || dsiemFiles.stderr);

      const shipperFiles = await exec(conn, 'docker exec alarm-shipper ls -la /var/log/dsiem/ 2>/dev/null');
      console.log('  Shipper sees:', shipperFiles.stdout || shipperFiles.stderr);

      const dsiemLogs = await exec(conn, 'docker logs --tail 15 dsiem 2>&1');
      console.log('\n  DSIEM logs:');
      console.log('  ' + dsiemLogs.stdout.split('\n').join('\n  '));

      // Restart alarm-shipper to pick up new data
      console.log('\n[4/4] Restarting alarm-shipper...');
      await exec(conn, 'docker restart alarm-shipper');
      await new Promise(r => setTimeout(r, 10000));

      const shipperLogs = await exec(conn, 'docker logs --tail 20 alarm-shipper 2>&1');
      console.log('  Shipper logs:');
      console.log('  ' + shipperLogs.stdout.split('\n').join('\n  '));

      // Check OpenSearch for new alarm types
      const alarms = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}}}}'`);
      console.log('\n=== ALARM TYPES ===');
      console.log(alarms.stdout);

      const ps = await exec(conn, 'docker ps --format "table {{.Names}}\\t{{.Status}}" 2>/dev/null');
      console.log('\n=== CONTAINERS ===');
      console.log(ps.stdout);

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
fix();
