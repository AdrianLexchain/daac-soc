const { Client } = require('ssh2');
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
    // Start the container
    const start = await exec(conn, 'docker start daac-soc-ui 2>&1');
    console.log('Start:', start.stdout || start.stderr);
    
    await new Promise(r => setTimeout(r, 5000));
    
    const logs = await exec(conn, 'docker logs daac-soc-ui 2>&1 | tail -30');
    console.log('\nLogs:', logs.stdout || logs.stderr);

    const ps = await exec(conn, 'docker ps -a --filter name=daac-soc-ui --format "{{.Status}}"');
    console.log('\nStatus:', ps.stdout || ps.stderr);

    const health = await exec(conn, 'curl -s http://localhost:8080/health -u "soc-admin:SocAdmin2026!" 2>/dev/null');
    console.log('\nHealth:', health.stdout || health.stderr || 'no response');
  } catch(e) {
    console.error('Error:', e.message);
  }
  conn.end();
});
conn.connect({ host: '10.200.131.63', port: 22, username: 'wazuhadmin', password: 'fWGGuwQSf0mFaTQmfglF', readyTimeout: 15000,
  algorithms: {
    kex: ['ecdh-sha2-nistp256','ecdh-sha2-nistp384','ecdh-sha2-nistp521','diffie-hellman-group14-sha256','diffie-hellman-group14-sha1','diffie-hellman-group-exchange-sha256'],
    serverHostKey: ['ssh-ed25519','ecdsa-sha2-nistp256','rsa-sha2-512','rsa-sha2-256','ssh-rsa']
  }
});
