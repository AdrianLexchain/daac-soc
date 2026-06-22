const { Client } = require('ssh2');
const fs = require('fs');
const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';
const BINARY = 'c:\\Users\\adrian.manole\\Downloads\\adrian_soc\\pro-engine\\pro-engine-linux';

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

async function deploy() {
  const binaryData = fs.readFileSync(BINARY);
  console.log(`Binary size: ${(binaryData.length / 1024 / 1024).toFixed(1)} MB`);

  const conn = new Client();
  conn.on('ready', async () => {
    console.log('=== SSH Connected ===\n');
    const sftp = await new Promise((resolve, reject) => {
      conn.sftp((err, sftp) => err ? reject(err) : resolve(sftp));
    });

    try {
      // 1. Upload binary via SFTP
      console.log('[1/5] Uploading new pro-engine binary...');
      await new Promise((resolve, reject) => {
        sftp.writeFile('/tmp/pro-engine-linux', binaryData, err => err ? reject(err) : resolve());
      });
      console.log('  Uploaded.\n');

      // 2. Make executable
      await exec(conn, 'chmod +x /tmp/pro-engine-linux');
      console.log('[2/5] Made executable.\n');

      // 3. Stop pro-engine
      console.log('[3/5] Stopping pro-engine...');
      const stop = await exec(conn, 'docker stop pro-engine');
      console.log('  ' + (stop.stdout || stop.stderr) + '\n');

      // 4. Copy binary into container
      console.log('[4/5] Injecting new binary into container...');
      const cp = await exec(conn, 'docker cp /tmp/pro-engine-linux pro-engine:/app/pro-engine');
      console.log('  ' + (cp.stderr || 'ok'));

      // Verify it's the new binary
      const verify = await exec(conn, 'docker start pro-engine && sleep 3 && docker exec pro-engine strings /app/pro-engine 2>/dev/null | grep -c "isRemoteAccessTool"');
      console.log('  Function count in binary:', verify.stdout || verify.stderr);
      console.log();

      // 5. Verify pro-engine is running with new code
      console.log('[5/5] Verifying pro-engine startup...');
      await new Promise(r => setTimeout(r, 5000));
      const logs = await exec(conn, 'docker logs --tail 10 pro-engine 2>&1');
      console.log(logs.stdout);

      // Also fix DSIEM ES_PASS
      console.log('\n=== FIXING DSIEM OpenSearch password ===');
      await exec(conn, 'docker stop dsiem && docker rm dsiem');
      const dsiemStart = await exec(conn, 'docker run -d --name dsiem --network single-node_default --restart unless-stopped -e ES_ADDR=https://wazuh.indexer:9200 -e ES_USER=admin -e ES_PASS=SecretPassword -e WEB_ES_ADDR=https://wazuh.indexer:9200 -e WEB_KBN_ADDR=https://wazuh.dashboard:5601 -v dsiem-logs:/dsiem/logs dsiem:latest');
      console.log('DSIEM started:', dsiemStart.stdout || dsiemStart.stderr);
      await new Promise(r => setTimeout(r, 8000));

      const dsiemLogs = await exec(conn, 'docker logs --tail 10 dsiem 2>&1');
      console.log('\nDSIEM logs:');
      console.log(dsiemLogs.stdout);

      // Final status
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
      serverHostKey: ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa']
    }
  });
}
deploy();
