const { Client } = require('ssh2');
const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';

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
      // Check DSIEM env for actual credentials
      console.log('=== DSIEM env ===');
      const env = await exec(conn, 'docker inspect dsiem --format "{{range .Config.Env}}{{println .}}{{end}}"');
      console.log(env.stdout);

      // Check wazuh indexer env
      console.log('=== Wazuh Indexer env ===');
      const idx = await exec(conn, 'docker inspect single-node-wazuh.indexer-1 --format "{{range .Config.Env}}{{println .}}{{end}}" | grep -i pass');
      console.log(idx.stdout);

      // Try with the correct password  
      console.log('=== Try OpenSearch with env credentials ===');
      const test1 = await exec(conn, 'curl -sk -u admin:admin "https://localhost:9200/_cat/indices?v" 2>&1 | head -5');
      console.log('admin:admin ->', test1.stdout);

      const test2 = await exec(conn, 'curl -sk -u admin:SecretPassword "https://localhost:9200/_cat/indices?v" 2>&1 | head -5');
      console.log('admin:SecretPassword ->', test2.stdout);

      // Try from inside the dsiem container
      console.log('\n=== From inside DSIEM container ===');
      const dsiemTest = await exec(conn, 'docker exec dsiem wget -qO- "http://localhost:8082/health" 2>/dev/null');
      console.log('DSIEM health (internal):', dsiemTest.stdout);

      // Check pro-engine env
      console.log('\n=== Pro-Engine env ===');
      const peEnv = await exec(conn, 'docker inspect pro-engine --format "{{range .Config.Env}}{{println .}}{{end}}" | grep -i -E "(pass|user|opensearch|es_)"');
      console.log(peEnv.stdout);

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
