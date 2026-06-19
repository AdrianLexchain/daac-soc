const { Client } = require('ssh2');

const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';

function exec(conn, cmd) {
  return new Promise((resolve, reject) => {
    conn.exec(cmd, (err, stream) => {
      if (err) return reject(err);
      let stdout = '', stderr = '';
      stream.on('data', d => stdout += d.toString());
      stream.stderr.on('data', d => stderr += d.toString());
      stream.on('close', (code) => {
        resolve({ stdout: stdout.trim(), stderr: stderr.trim(), code });
      });
    });
  });
}

const conn = new Client();
conn.on('ready', async () => {
  console.log('SSH connected to', HOST);
  
  try {
    // Check Docker containers
    const containers = await exec(conn, 'sudo docker ps --format "{{.Names}} {{.Status}}" 2>/dev/null || docker ps --format "{{.Names}} {{.Status}}"');
    console.log('\n=== Running Containers ===');
    console.log(containers.stdout || containers.stderr);

    // Check docker-compose location
    const compose = await exec(conn, 'ls -la /home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml 2>/dev/null');
    console.log('\n=== Docker Compose ===');
    console.log(compose.stdout || 'Not found at expected path');

    // Check current dashboard
    const dashboard = await exec(conn, 'ls -la /opt/soc/ 2>/dev/null || echo "No /opt/soc/ directory"');
    console.log('\n=== /opt/soc/ ===');
    console.log(dashboard.stdout);

    // Check if server-pure.js is running
    const nodeProc = await exec(conn, 'ps aux | grep -i "server-pure\\|pro-ui-host\\|node.*soc" | grep -v grep');
    console.log('\n=== Node.js Processes ===');
    console.log(nodeProc.stdout || 'None found');

    // Check disk space
    const disk = await exec(conn, 'df -h / /opt 2>/dev/null | head -5');
    console.log('\n=== Disk Space ===');
    console.log(disk.stdout);

    // Check DSIEM files
    const dsiem = await exec(conn, 'ls -la /opt/soc/dsiem/ 2>/dev/null || echo "No DSIEM configs yet"');
    console.log('\n=== DSIEM Configs ===');
    console.log(dsiem.stdout);

    // Check pro-engine
    const proengine = await exec(conn, 'ls -la /opt/soc/pro-engine* 2>/dev/null || echo "No pro-engine found"');
    console.log('\n=== pro-engine ===');
    console.log(proengine.stdout);

    // Check soc-redis
    const redis = await exec(conn, 'docker ps --filter "name=redis" --format "{{.Names}} {{.Status}}" 2>/dev/null');
    console.log('\n=== Redis ===');
    console.log(redis.stdout || 'Not running');

  } catch(e) {
    console.error('Error:', e.message);
  }
  
  conn.end();
});

conn.on('error', (err) => {
  console.error('SSH Error:', err.message);
});

conn.connect({
  host: HOST,
  port: 22,
  username: USER,
  password: PASS,
  readyTimeout: 15000,
  algorithms: {
    kex: [
      'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
      'diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1',
      'diffie-hellman-group-exchange-sha256'
    ],
    serverHostKey: [
      'ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa'
    ]
  }
});
