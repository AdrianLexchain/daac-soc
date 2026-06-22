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
    // 1. Check what directives are loaded in DSIEM
    console.log('=== DSIEM Directives API ===');
    const dirs = await exec(conn, 'curl -s http://localhost:8082/api/v1/directives 2>/dev/null');
    console.log(dirs.stdout.slice(0, 5000) || dirs.stderr || 'no response');

    // 2. Check DSIEM health (alarms per directive)
    console.log('\n=== DSIEM Health ===');
    const health = await exec(conn, 'curl -s http://localhost:8082/health 2>/dev/null');
    console.log(health.stdout || health.stderr);

    // 3. Check what plugin_id/sid combinations exist in siem_events
    console.log('\n=== siem_events plugin distribution ===');
    const plugins = await exec(conn, `curl -sk https://localhost:9200/siem_events/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d '{"size":0,"aggs":{"by_plugin_id":{"terms":{"field":"plugin_id","size":20},"aggs":{"by_sid":{"terms":{"field":"plugin_sid","size":10}}}}}}' 2>/dev/null`);
    console.log(plugins.stdout.slice(0, 3000) || plugins.stderr);

    // 4. Check siem_events count
    console.log('\n=== siem_events count ===');
    const count = await exec(conn, 'curl -sk https://localhost:9200/siem_events/_count -u "admin:SecretPassword" 2>/dev/null');
    console.log(count.stdout || count.stderr);

    // 5. Check a sample of siem_events to see what's being sent to DSIEM
    console.log('\n=== Sample siem_events ===');
    const sample = await exec(conn, `curl -sk https://localhost:9200/siem_events/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d '{"size":3,"sort":[{"@timestamp":"desc"}]}' 2>/dev/null`);
    console.log(sample.stdout.slice(0, 4000) || sample.stderr);

    // 6. Check what directives are on disk
    console.log('\n=== DSIEM directive files ===');
    const dirFiles = await exec(conn, 'docker exec dsiem ls -la /home/dsiem/etc/directives/ 2>/dev/null || docker exec dsiem find / -name "*.json" -path "*/directives/*" 2>/dev/null');
    console.log(dirFiles.stdout || dirFiles.stderr);

    // 7. Read the actual directive configs
    console.log('\n=== Directive: rat_usage.json ===');
    const ratDir = await exec(conn, 'docker exec dsiem cat /home/dsiem/etc/directives/rat_usage.json 2>/dev/null');
    console.log(ratDir.stdout.slice(0, 2000) || ratDir.stderr);

    // 8. Check alarm-shipper - what is it doing?
    console.log('\n=== alarm-shipper container ===');
    const shipperImg = await exec(conn, 'docker inspect alarm-shipper --format "{{.Config.Image}}" 2>/dev/null');
    console.log('Image:', shipperImg.stdout || shipperImg.stderr);
    const shipperLogs = await exec(conn, 'docker logs alarm-shipper --tail 20 2>&1');
    console.log('Logs:', shipperLogs.stdout.slice(0, 2000) || shipperLogs.stderr);

    // 9. Check DSIEM logs
    console.log('\n=== DSIEM logs (last 20) ===');
    const dsiemLogs = await exec(conn, 'docker logs dsiem --tail 20 2>&1');
    console.log(dsiemLogs.stdout.slice(0, 2000) || dsiemLogs.stderr);

    // 10. Check wazuh-alerts to see what raw alert types exist
    console.log('\n=== Wazuh alert rule groups (last 24h) ===');
    const groups = await exec(conn, `curl -sk https://localhost:9200/wazuh-alerts-*/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d '{"size":0,"query":{"range":{"timestamp":{"gte":"now-24h"}}},"aggs":{"by_groups":{"terms":{"field":"rule.groups.keyword","size":20}},"by_rule_id":{"terms":{"field":"rule.id.keyword","size":20}}}}' 2>/dev/null`);
    console.log(groups.stdout.slice(0, 3000) || groups.stderr);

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
