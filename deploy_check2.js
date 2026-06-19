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
      stream.on('close', (code) => resolve({ stdout: stdout.trim(), stderr: stderr.trim(), code }));
    });
  });
}

const conn = new Client();
conn.on('ready', async () => {
  try {
    // Find daac-soc-ui container mount points
    const inspect = await exec(conn, 'sudo docker inspect daac-soc-ui --format "{{json .Mounts}}" 2>/dev/null | python3 -m json.tool 2>/dev/null || sudo docker inspect daac-soc-ui --format "{{json .Mounts}}"');
    console.log('=== daac-soc-ui Mounts ===');
    console.log(inspect.stdout);

    // Check docker-compose content
    const compose = await exec(conn, 'cat /home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml');
    console.log('\n=== docker-compose.yml ===');
    console.log(compose.stdout.slice(0, 3000));

    // Check pro-engine container mounts
    const peInspect = await exec(conn, 'sudo docker inspect pro-engine --format "{{json .Mounts}}" 2>/dev/null');
    console.log('\n=== pro-engine Mounts ===');
    console.log(peInspect.stdout);

    // Find where dist files are on host
    const findDist = await exec(conn, 'find /home/wazuhadmin -name "index.html" -path "*/dist/*" 2>/dev/null | head -5');
    console.log('\n=== dist/index.html locations ===');
    console.log(findDist.stdout || 'Not found in /home/wazuhadmin');

    // Check /opt for soc files
    const optFind = await exec(conn, 'find /opt -maxdepth 3 -type f 2>/dev/null | head -20');
    console.log('\n=== /opt files ===');
    console.log(optFind.stdout || 'Nothing in /opt');

    // Check pro-engine Dockerfile/image
    const peImage = await exec(conn, 'sudo docker images pro-engine --format "{{.Repository}}:{{.Tag}} {{.Size}} {{.CreatedSince}}"');
    console.log('\n=== pro-engine Image ===');
    console.log(peImage.stdout || 'Not found');

    // Check if DSIEM image exists
    const dsiemImage = await exec(conn, 'sudo docker images dsiem --format "{{.Repository}}:{{.Tag}} {{.Size}}" 2>/dev/null');
    console.log('\n=== DSIEM Image ===');
    console.log(dsiemImage.stdout || 'Not found');

    // Check network
    const network = await exec(conn, 'sudo docker network ls --format "{{.Name}}" | grep -i wazuh');
    console.log('\n=== Docker Networks ===');
    console.log(network.stdout);

  } catch(e) {
    console.error('Error:', e.message);
  }
  conn.end();
});

conn.on('error', (err) => console.error('SSH Error:', err.message));
conn.connect({ host: HOST, port: 22, username: USER, password: PASS, readyTimeout: 15000,
  algorithms: {
    kex: ['ecdh-sha2-nistp256','ecdh-sha2-nistp384','ecdh-sha2-nistp521','diffie-hellman-group14-sha256','diffie-hellman-group14-sha1','diffie-hellman-group-exchange-sha256'],
    serverHostKey: ['ssh-ed25519','ecdsa-sha2-nistp256','rsa-sha2-512','rsa-sha2-256','ssh-rsa']
  }
});
