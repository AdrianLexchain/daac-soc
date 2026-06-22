const { Client } = require('ssh2');
const fs = require('fs');

const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';

function exec(conn, cmd, timeout = 60000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timeout: ' + cmd.slice(0, 60))), timeout);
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
  const binPath = 'c:\\Users\\adrian.manole\\Downloads\\adrian_soc\\pro-engine\\pro-engine-linux';
  const binData = fs.readFileSync(binPath);
  console.log(`Binary size: ${binData.length} bytes`);

  const conn = new Client();
  conn.on('ready', async () => {
    console.log('=== SSH Connected ===\n');
    const sftp = await new Promise((resolve, reject) => {
      conn.sftp((err, sftp) => err ? reject(err) : resolve(sftp));
    });

    try {
      // 1. Upload binary via SFTP
      console.log('[1/4] Uploading pro-engine binary...');
      await new Promise((resolve, reject) => {
        sftp.writeFile('/tmp/pro-engine-linux', binData, err => err ? reject(err) : resolve());
      });
      await exec(conn, 'chmod +x /tmp/pro-engine-linux');
      console.log('  Uploaded.\n');

      // 2. Find where pro-engine binary is mounted/copied
      console.log('[2/4] Locating pro-engine binary path...');
      const peInspect = await exec(conn, 'docker inspect pro-engine --format "{{json .Mounts}}" 2>/dev/null');
      console.log('  Mounts:', peInspect.stdout || 'none');

      // Check if binary is baked into the image or mounted
      const peImage = await exec(conn, 'docker inspect pro-engine --format "{{.Config.Image}}" 2>/dev/null');
      console.log('  Image:', peImage.stdout);

      // Check where the binary runs from inside the container
      const peCmd = await exec(conn, 'docker inspect pro-engine --format "{{json .Config.Cmd}}" 2>/dev/null');
      console.log('  Cmd:', peCmd.stdout);

      const peEntrypoint = await exec(conn, 'docker inspect pro-engine --format "{{json .Config.Entrypoint}}" 2>/dev/null');
      console.log('  Entrypoint:', peEntrypoint.stdout);

      // Check network
      const peNet = await exec(conn, 'docker inspect pro-engine --format "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}" 2>/dev/null');
      const network = peNet.stdout || 'single-node_default';
      console.log('  Network:', network);

      // Check env vars
      const peEnv = await exec(conn, 'docker inspect pro-engine --format "{{json .Config.Env}}" 2>/dev/null');
      console.log('  Env:', peEnv.stdout.slice(0, 300));

      // 3. Rebuild pro-engine image with new binary
      console.log('\n[3/4] Rebuilding pro-engine...');
      
      // Copy binary to a build context
      await exec(conn, 'mkdir -p /tmp/pe-build && cp /tmp/pro-engine-linux /tmp/pe-build/pro-engine');
      
      // Create Dockerfile
      await exec(conn, `cat > /tmp/pe-build/Dockerfile << 'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pro-engine .
RUN chmod +x pro-engine
CMD ["./pro-engine"]
EOF`);
      
      // Build
      const build = await exec(conn, 'cd /tmp/pe-build && docker build -t pro-engine:latest . 2>&1', 120000);
      console.log('  Build:', build.stdout.split('\n').slice(-3).join('\n  '));

      // 4. Restart pro-engine
      console.log('\n[4/4] Restarting pro-engine...');
      await exec(conn, 'docker stop pro-engine && docker rm pro-engine', 30000);

      // Parse env vars from the original config
      const envStr = peEnv.stdout;
      let envArgs = '';
      try {
        const envArr = JSON.parse(envStr);
        for (const e of envArr) {
          envArgs += ` -e "${e}"`;
        }
      } catch (e) {
        console.log('  WARNING: Could not parse env vars, using defaults');
        envArgs = ' -e DSIEM_ADDR=http://dsiem:8080 -e REDIS_ADDR=soc-redis:6379 -e OPENSEARCH_ADDR=https://wazuh.indexer:9200 -e OPENSEARCH_USER=admin -e OPENSEARCH_PASS=SecretPassword';
      }

      const runCmd = `docker run -d --name pro-engine --restart always --network ${network}${envArgs} pro-engine:latest`;
      const run = await exec(conn, runCmd, 30000);
      console.log('  Container:', run.stdout || run.stderr);

      // Verify
      await new Promise(r => setTimeout(r, 5000));
      const logs = await exec(conn, 'docker logs pro-engine 2>&1 | tail -10');
      console.log('\n  Logs:', logs.stdout || logs.stderr);

      const ps = await exec(conn, 'docker ps --format "table {{.Names}}\\t{{.Status}}" 2>/dev/null');
      console.log('\n=== All containers ===\n' + ps.stdout);

    } catch (e) {
      console.error('DEPLOY ERROR:', e.message);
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
