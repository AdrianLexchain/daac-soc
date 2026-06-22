const { Client } = require('ssh2');
const fs = require('fs');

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

async function deploy() {
  const binData = fs.readFileSync('c:\\Users\\adrian.manole\\Downloads\\adrian_soc\\pro-engine\\pro-engine-linux');
  console.log(`Binary: ${binData.length} bytes`);

  const conn = new Client();
  conn.on('ready', async () => {
    console.log('=== SSH Connected ===\n');
    const sftp = await new Promise((resolve, reject) => {
      conn.sftp((err, sftp) => err ? reject(err) : resolve(sftp));
    });

    try {
      // Upload binary
      console.log('[1/3] Uploading binary to /tmp...');
      await new Promise((resolve, reject) => {
        sftp.writeFile('/tmp/pro-engine-linux', binData, err => err ? reject(err) : resolve());
      });
      console.log('  Done.\n');

      // Stop container, copy binary into it, commit, restart
      console.log('[2/3] Injecting binary into pro-engine container...');
      await exec(conn, 'docker stop pro-engine', 15000);
      console.log('  Stopped.');
      
      // Copy binary into the stopped container
      const cp = await exec(conn, 'docker cp /tmp/pro-engine-linux pro-engine:/app/pro-engine', 15000);
      console.log('  Copied:', cp.stdout || cp.stderr || 'ok');
      
      // Make it executable
      // Note: can't exec in stopped container, but docker cp preserves nothing — need to start and chmod
      // Alternative: commit a modified container
      // Actually, docker cp to a stopped container works, and permissions can be set differently
      
      // Start the container (it will use the new binary)
      console.log('  Starting...');
      const start = await exec(conn, 'docker start pro-engine', 15000);
      console.log('  Started:', start.stdout || start.stderr);

      // Fix permissions (the binary might not be executable)
      await new Promise(r => setTimeout(r, 2000));
      
      // Check if it's running
      const ps = await exec(conn, 'docker ps --filter name=pro-engine --format "{{.Status}}" 2>/dev/null');
      console.log('  Status:', ps.stdout || ps.stderr);

      // If it crashed, the binary might not be executable. Use docker exec to fix.
      if (!ps.stdout.includes('Up')) {
        console.log('  Container not running, trying chmod approach...');
        // Create a new image from the stopped container with fixed permissions
        await exec(conn, 'docker start pro-engine 2>/dev/null; sleep 1; docker exec pro-engine chmod +x /app/pro-engine 2>/dev/null');
        
        // Alternative: commit the container as new image
        const commit = await exec(conn, 'docker commit pro-engine pro-engine-new:latest 2>&1');
        console.log('  Committed:', commit.stdout || commit.stderr);
        
        // Recreate with new image
        await exec(conn, 'docker rm -f pro-engine 2>/dev/null');
        const netCheck = await exec(conn, 'docker network ls --format "{{.Name}}" | grep -v bridge | grep -v host | grep -v none | head -1');
        const network = netCheck.stdout || 'single-node_default';
        
        const run = await exec(conn, `docker run -d --name pro-engine --restart always --network ${network} -e DSIEM_ADDR=http://dsiem:8080 -e REDIS_ADDR=soc-redis:6379 -e OPENSEARCH_ADDR=https://wazuh.indexer:9200 -e OPENSEARCH_USER=admin -e OPENSEARCH_PASS=SecretPassword pro-engine-new:latest 2>&1`);
        console.log('  Run:', run.stdout || run.stderr);
      }

      // Verify
      await new Promise(r => setTimeout(r, 5000));
      const logs = await exec(conn, 'docker logs pro-engine 2>&1 | tail -15');
      console.log('\n  Logs:\n', logs.stdout || logs.stderr);

      const health = await exec(conn, 'curl -s http://localhost:8081/health 2>/dev/null');
      console.log('\n  Health:', health.stdout || health.stderr || 'no response');

      const allPs = await exec(conn, 'docker ps --format "table {{.Names}}\\t{{.Status}}" 2>/dev/null');
      console.log('\n=== All containers ===\n' + allPs.stdout);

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
