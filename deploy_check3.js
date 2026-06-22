const { Client } = require('ssh2');
const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';
function exec(conn, cmd, timeout=30000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timeout')), timeout);
    conn.exec(cmd, (err, stream) => {
      if (err) { clearTimeout(t); return reject(err); }
      let stdout='', stderr='';
      stream.on('data', d => stdout += d.toString());
      stream.stderr.on('data', d => stderr += d.toString());
      stream.on('close', code => { clearTimeout(t); resolve({stdout:stdout.trim(), stderr:stderr.trim(), code}); });
    });
  });
}
const conn = new Client();
conn.on('ready', async () => {
  try {
    // Check dashboard health
    const health = await exec(conn, 'curl -s http://localhost:8080/health -u "soc-admin:SocAdmin2026!" 2>/dev/null');
    console.log('Dashboard health:', health.stdout || health.stderr);

    // Check DSIEM
    const dsiemHealth = await exec(conn, 'curl -s http://localhost:8082/health 2>/dev/null || curl -s http://localhost:8080/api/v1/health 2>/dev/null');
    console.log('\nDSIEM health:', dsiemHealth.stdout || dsiemHealth.stderr || 'no response');

    // Check docker-compose for DSIEM config
    const compose = await exec(conn, 'cat /home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml 2>/dev/null | head -120');
    console.log('\nDocker-compose (first 120 lines):\n' + compose.stdout);

    // Check what's in the dashboard container
    const dashFiles = await exec(conn, 'sudo docker exec daac-soc-ui ls -la /app/ 2>/dev/null');
    console.log('\nDashboard /app/ files:\n' + dashFiles.stdout);

    // Check if server-pure.js has DSIEM references
    const serverCheck = await exec(conn, 'sudo docker exec daac-soc-ui grep -c "dsiem\\|DSIEM\\|siem_alarms" /app/server-pure.js 2>/dev/null');
    console.log('\nDSIEM references in server-pure.js:', serverCheck.stdout || 'none');

    // Check if dashboard frontend has DSIEM code
    const frontCheck = await exec(conn, 'sudo docker exec daac-soc-ui grep -rl "siem_alarms\\|DSIEM" /app/dist/ 2>/dev/null');
    console.log('DSIEM references in dist:', frontCheck.stdout || 'none');

    // Check DSIEM alarms index
    const alarms = await exec(conn, 'curl -sk https://localhost:9200/siem_alarms-*/_count -u "admin:SecretPassword" 2>/dev/null');
    console.log('\nDSIEM alarms count:', alarms.stdout || alarms.stderr);

    // Check pro-engine
    const pe = await exec(conn, 'sudo docker logs pro-engine --tail 5 2>&1');
    console.log('\npro-engine logs (last 5):', pe.stdout || pe.stderr);

    // Check alarm-shipper
    const as = await exec(conn, 'sudo docker logs alarm-shipper --tail 5 2>&1');
    console.log('\nalarm-shipper logs (last 5):', as.stdout || as.stderr);

    // Check dsiem logs
    const dsiemLogs = await exec(conn, 'sudo docker logs dsiem --tail 5 2>&1');
    console.log('\ndsiem logs (last 5):', dsiemLogs.stdout || dsiemLogs.stderr);

  } catch(e) {
    console.error('Error:', e.message);
  }
  conn.end();
});
conn.on('error', e => console.error('SSH Error:', e.message));
conn.connect({ host: HOST, port: 22, username: USER, password: PASS, readyTimeout: 15000,
  algorithms: {
    kex: ['ecdh-sha2-nistp256','ecdh-sha2-nistp384','ecdh-sha2-nistp521','diffie-hellman-group14-sha256','diffie-hellman-group14-sha1','diffie-hellman-group-exchange-sha256'],
    serverHostKey: ['ssh-ed25519','ecdsa-sha2-nistp256','rsa-sha2-512','rsa-sha2-256','ssh-rsa']
  }
});
