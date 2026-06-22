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

async function fix() {
  const conn = new Client();
  conn.on('ready', async () => {
    try {
      // Check alarm-shipper container config
      console.log('=== ALARM-SHIPPER CONFIG ===');
      const inspect = await exec(conn, 'docker inspect alarm-shipper --format "{{json .Mounts}}" 2>/dev/null');
      console.log(inspect.stdout);

      // Check if alarm-shipper can see files
      console.log('\n=== ALARM-SHIPPER FILE VIEW ===');
      const ls = await exec(conn, 'docker exec alarm-shipper sh -c "ls -la /var/log/dsiem/ 2>/dev/null || ls -la /dsiem/logs/ 2>/dev/null || echo NO_FILES"');
      console.log(ls.stdout || ls.stderr);

      // Check docker volume info
      console.log('\n=== VOLUME INFO ===');
      const vol = await exec(conn, 'docker volume inspect dsiem-logs 2>/dev/null');
      console.log(vol.stdout);

      // Restart alarm-shipper
      console.log('\n=== RESTARTING ALARM-SHIPPER ===');
      const restart = await exec(conn, 'docker restart alarm-shipper');
      console.log(restart.stdout || restart.stderr);
      await new Promise(r => setTimeout(r, 5000));

      // Check alarm-shipper logs after restart
      const shipperLogs = await exec(conn, 'docker logs --tail 20 alarm-shipper 2>&1');
      console.log('\n=== ALARM-SHIPPER LOGS (after restart) ===');
      console.log(shipperLogs.stdout);

      // Check if it sees files now
      const ls2 = await exec(conn, 'docker exec alarm-shipper sh -c "ls -la /var/log/dsiem/ 2>/dev/null"');
      console.log('\n=== ALARM-SHIPPER FILE VIEW (after restart) ===');
      console.log(ls2.stdout || ls2.stderr);

      // Check if new alarms appeared in OpenSearch
      console.log('\n=== ALARM TYPES IN OPENSEARCH ===');
      const alarms = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}}}}'`);
      console.log(alarms.stdout);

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
