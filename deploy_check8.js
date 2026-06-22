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
    // Check pro-engine logs for DSIEM posting
    console.log('=== pro-engine recent logs ===');
    const logs = await exec(conn, 'docker logs pro-engine --since 1m 2>&1 | tail -30');
    console.log(logs.stdout || logs.stderr);

    // Check DSIEM logs for new backlog types
    console.log('\n=== DSIEM logs (last 30) ===');
    const dsiemLogs = await exec(conn, 'docker logs dsiem --since 1m 2>&1 | tail -30');
    console.log(dsiemLogs.stdout || dsiemLogs.stderr);

    // Check recent alarms by title/directive
    console.log('\n=== Recent DSIEM alarms by directive ===');
    const alarms = await exec(conn, `curl -sk https://localhost:9200/siem_alarms-*/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d '{"size":5,"_source":["title","alarm_id","kingdom","category","risk_class","started_at"],"sort":[{"started_at":"desc"}]}' 2>/dev/null`);
    console.log(alarms.stdout.slice(0, 3000) || alarms.stderr);

    // Count alarms by title
    console.log('\n=== Alarm distribution by title ===');
    const titleAgg = await exec(conn, `curl -sk https://localhost:9200/siem_alarms-*/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d '{"size":0,"query":{"range":{"started_at":{"gte":"now-5m"}}},"aggs":{"by_title":{"terms":{"field":"title.keyword","size":10}}}}' 2>/dev/null`);
    console.log(titleAgg.stdout.slice(0, 2000) || titleAgg.stderr);

    // Check health endpoint
    console.log('\n=== pro-engine health ===');
    const health = await exec(conn, 'curl -s http://localhost:8081/health 2>/dev/null');
    console.log(health.stdout || health.stderr || 'no response');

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
