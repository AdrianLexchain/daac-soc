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
      // DSIEM watchdog status
      console.log('=== DSIEM WATCHDOG ===');
      const logs = await exec(conn, 'docker logs --tail 30 dsiem 2>&1');
      const relevant = logs.stdout.split('\n').filter(l => 
        l.includes('directives') || l.includes('Successfully') || l.includes('Creating new backlog')
      );
      console.log(relevant.join('\n'));

      // Alarm diversity - all alarms from today
      console.log('\n=== ALL ALARM TYPES TODAY ===');
      const today = new Date();
      const todayStart = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate()));
      const ts = Math.floor(todayStart.getTime() / 1000);
      const agg = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"started_at":{"gte":${ts}}}},"aggs":{"titles":{"terms":{"field":"title.keyword","size":20}},"kingdoms":{"terms":{"field":"kingdom.keyword","size":10}},"categories":{"terms":{"field":"category.keyword","size":10}}}}'`);
      console.log(agg.stdout);

      // Newest alarms
      console.log('\n=== 10 NEWEST ALARMS ===');
      const latest = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":10,"sort":[{"started_at":"desc"}],"_source":["title","kingdom","category","risk","started_at","status"]}'`);
      console.log(latest.stdout);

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
