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

async function debug() {
  const conn = new Client();
  conn.on('ready', async () => {
    try {
      // 1. Check pro-engine logs to see what plugin_sids it's assigning
      console.log('=== PRO-ENGINE LOGS (last 30 lines) ===');
      const peLogs = await exec(conn, 'docker logs --tail 30 pro-engine 2>&1');
      console.log(peLogs.stdout);

      // 2. Check what events DSIEM is receiving (look at log files)
      console.log('\n=== DSIEM LOG FILES ===');
      const dsiemLogDir = await exec(conn, 'docker exec dsiem ls /dsiem/logs/ 2>/dev/null || docker exec dsiem ls /var/log/dsiem/ 2>/dev/null');
      console.log('Log dir:', dsiemLogDir.stdout || dsiemLogDir.stderr);

      // 3. Check siem_events for ANY events with plugin_sid field
      console.log('\n=== SIEM EVENTS: Check plugin_sid field existence ===');
      const sidCheck = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_events/_search?pretty' -H 'Content-Type: application/json' -d '{"size":3,"sort":[{"@timestamp":"desc"}],"_source":["title","source","plugin_id","plugin_sid","url","subtype","action","win_event_id"]}'`);
      console.log(sidCheck.stdout);

      // 4. Check DSIEM backlog/events log
      console.log('\n=== DSIEM event log (last 20 lines) ===');
      const evtLog = await exec(conn, 'docker exec dsiem sh -c "tail -20 /dsiem/logs/*.json 2>/dev/null || tail -20 /var/log/dsiem/*.json 2>/dev/null || echo NO_LOGS"');
      console.log(evtLog.stdout || evtLog.stderr);

      // 5. Check the pro-engine binary - is it the new one?
      console.log('\n=== PRO-ENGINE BINARY CHECK ===');
      const binaryCheck = await exec(conn, 'docker exec pro-engine strings /app/pro-engine 2>/dev/null | grep -i "isRemoteAccessTool\\|rat_keyword\\|win_event_id\\|windowsEventIDToSID" | head -10');
      console.log('Binary strings:', binaryCheck.stdout || 'NONE FOUND - OLD BINARY?');

      // 6. Check what the most recent RAT alarm event looked like
      console.log('\n=== LATEST RAT ALARM DETAIL ===');
      const latestAlarm = await exec(conn, `curl -sk -u ${AUTH} 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":1,"sort":[{"started_at":"desc"}]}'`);
      console.log(latestAlarm.stdout);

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
debug();
