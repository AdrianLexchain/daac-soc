const { Client } = require('ssh2');
const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';
function exec(conn, cmd, timeout=30000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timeout: ' + cmd.slice(0,60))), timeout);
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
    // 1. Check what DSIEM directives are actually loaded
    console.log('=== DSIEM Directives ===');
    const directives = await exec(conn, 'curl -s http://localhost:8082/api/v1/directives 2>/dev/null || curl -s http://localhost:8082/directives 2>/dev/null');
    console.log(directives.stdout.slice(0, 3000) || directives.stderr || 'no response');

    // 2. Check a sample DSIEM alarm to see the ID format
    console.log('\n=== Sample DSIEM Alarms ===');
    const alarms = await exec(conn, 'curl -sk https://localhost:9200/siem_alarms-*/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d \'{"size":3,"sort":[{"updated_at":"desc"}]}\' 2>/dev/null');
    console.log(alarms.stdout.slice(0, 4000) || alarms.stderr);

    // 3. Check DSIEM alarm ID format - specifically the _id field
    console.log('\n=== Alarm IDs ===');
    const alarmIds = await exec(conn, 'curl -sk https://localhost:9200/siem_alarms-*/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d \'{"size":5,"_source":["alarm_id","name","directive_name","risk_class","status"],"sort":[{"updated_at":"desc"}]}\' 2>/dev/null');
    console.log(alarmIds.stdout.slice(0, 3000) || alarmIds.stderr);

    // 4. Check what the dashboard frontend is actually serving (check the JS bundle)
    console.log('\n=== Dashboard Build Check ===');
    const dashBuild = await exec(conn, 'curl -s http://localhost:8080/ 2>/dev/null | head -20');
    console.log(dashBuild.stdout.slice(0, 1000) || dashBuild.stderr);

    // 5. Check the JS file hash to see if it's our latest build
    const jsFiles = await exec(conn, 'curl -s http://localhost:8080/ 2>/dev/null | grep -oP \'src="/assets/[^"]+"\'');
    console.log('\nJS files in HTML:', jsFiles.stdout || 'none found');

    // 6. Check DSIEM directive files on disk
    console.log('\n=== DSIEM Directive Files on Disk ===');
    const dirFiles = await exec(conn, 'find / -path "*/dsiem/directives*" -name "*.json" 2>/dev/null | head -20');
    console.log(dirFiles.stdout || 'none found');

    // 7. Check DSIEM container volumes
    console.log('\n=== DSIEM Container Inspect ===');
    const dsiemVol = await exec(conn, 'docker inspect dsiem --format "{{json .Mounts}}" 2>/dev/null');
    console.log(dsiemVol.stdout.slice(0, 2000) || dsiemVol.stderr);

    // 8. Check the server-pure.js for incident detail handling
    console.log('\n=== Server incident route ===');
    const serverIncident = await exec(conn, 'curl -s http://localhost:8080/api/siem_alarms-*/_search -u "soc-admin:SocAdmin2026!" -H "Content-Type: application/json" -d \'{"size":1,"query":{"term":{"alarm_id":"pZPPTVNnM"}}}\' 2>/dev/null');
    console.log(serverIncident.stdout.slice(0, 1000) || serverIncident.stderr);

    // 9. Check DSIEM event feed - what types of events are coming in
    console.log('\n=== DSIEM Event Types ===');
    const eventTypes = await exec(conn, 'curl -sk https://localhost:9200/siem_events/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d \'{"size":0,"aggs":{"by_plugin":{"terms":{"field":"plugin_id","size":20}}}}\' 2>/dev/null');
    console.log(eventTypes.stdout.slice(0, 1000) || eventTypes.stderr);

  } catch(e) {
    console.error('Error:', e.message);
  }
  conn.end();
});
conn.on('error', e => console.error('SSH Error:', e.message));
conn.connect({ host: HOST, port: 22, username: USER, password: PASS, readyTimeout: 15000,
  algorithms: {
    kex: ['ecdh-sha2-nistp256','ecdh-sha2-nistp384','ecdh-sha2-nistp521','diffie-hellman-group14-sha256','diffie-hellman-group14-sha1','diffie-hellman-group-exchange-sha256'],
    serverHostKey: ['ssh-ed25519','ecdsa-sha2-nistp256','ecdsa-sha2-nistp256','rsa-sha2-512','rsa-sha2-256','ssh-rsa']
  }
});
