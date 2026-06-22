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

async function verify() {
  const conn = new Client();
  conn.on('ready', async () => {
    try {
      // 1. Check pro-engine health and event flow
      console.log('=== PRO-ENGINE STATUS ===');
      const peHealth = await exec(conn, 'curl -s http://localhost:8081/health 2>/dev/null');
      console.log('Health:', peHealth.stdout || peHealth.stderr);
      const peLogs = await exec(conn, 'docker logs --tail 5 pro-engine 2>&1');
      console.log('Logs:', peLogs.stdout);

      // 2. Check DSIEM watchdog for directive activity
      console.log('\n=== DSIEM WATCHDOG ===');
      const dsiemLogs = await exec(conn, 'docker logs --tail 20 dsiem 2>&1');
      const watchdog = dsiemLogs.stdout.split('\n').filter(l => l.includes('directives') || l.includes('backlog') || l.includes('alarm'));
      console.log(watchdog.join('\n'));

      // 3. Check alarm diversity (new alarms since restart ~3 min ago)
      console.log('\n=== NEW ALARMS (last 5 min) ===');
      const ts = Math.floor(Date.now()/1000) - 300;
      const alarms = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"started_at":{"gte":${ts}}}},"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}}}}'`);
      console.log(alarms.stdout);

      // 4. Sample new alarms
      console.log('\n=== LATEST NEW ALARMS ===');
      const latest = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":5,"sort":[{"started_at":"desc"}],"_source":["title","kingdom","category","risk","started_at","status"]}'`);
      console.log(latest.stdout);

      // 5. Check siem_events for what's being processed
      console.log('\n=== RECENT SIEM EVENTS (title distribution) ===');
      const events = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_events/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"@timestamp":{"gte":"now-5m"}}},"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}}}}'`);
      console.log(events.stdout);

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
verify();
