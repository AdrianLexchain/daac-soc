const { Client } = require('ssh2');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';
const BASE = 'c:\\Users\\adrian.manole\\Downloads\\adrian_soc';

function exec(conn, cmd, timeout = 180000) {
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

function createTar(files) {
  const blocks = [];
  for (const f of files) {
    const nameBytes = Buffer.from(f.path, 'utf8');
    const size = f.data.length;
    const header = Buffer.alloc(512, 0);
    nameBytes.copy(header, 0, 0, Math.min(nameBytes.length, 100));
    Buffer.from('0000644\0', 'ascii').copy(header, 100);
    Buffer.from('0001000\0', 'ascii').copy(header, 108);
    Buffer.from('0001000\0', 'ascii').copy(header, 116);
    Buffer.from(size.toString(8).padStart(11, '0') + '\0', 'ascii').copy(header, 124);
    const mtime = Math.floor(Date.now() / 1000);
    Buffer.from(mtime.toString(8).padStart(11, '0') + '\0', 'ascii').copy(header, 136);
    Buffer.from('        ', 'ascii').copy(header, 148);
    header[156] = 0x30;
    Buffer.from('ustar\0', 'ascii').copy(header, 257);
    Buffer.from('00', 'ascii').copy(header, 263);
    let checksum = 0;
    for (let i = 0; i < 512; i++) checksum += header[i];
    Buffer.from(checksum.toString(8).padStart(6, '0') + '\0 ', 'ascii').copy(header, 148);
    blocks.push(header);
    blocks.push(f.data);
    const padLen = (512 - (size % 512)) % 512;
    if (padLen > 0) blocks.push(Buffer.alloc(padLen, 0));
  }
  blocks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(blocks);
}

async function deploy() {
  console.log('=== Preparing deployment bundle ===');
  const distDir = path.join(BASE, 'soc_app', 'daac-soc-ui', 'dist');
  const files = [];
  function addDir(dir, prefix) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const localPath = path.join(dir, entry.name);
      const remotePath = prefix + '/' + entry.name;
      if (entry.isDirectory()) { addDir(localPath, remotePath); }
      else { files.push({ path: remotePath, data: fs.readFileSync(localPath) }); }
    }
  }
  addDir(distDir, 'dist');
  files.push({ path: 'server-pure.js', data: fs.readFileSync(path.join(BASE, 'soc_app', 'daac-soc-ui', 'server-pure.js')) });
  files.push({ path: 'package.json', data: fs.readFileSync(path.join(BASE, 'soc_app', 'daac-soc-ui', 'package.json')) });
  const tar = createTar(files);
  const tarGz = zlib.gzipSync(tar);
  console.log(`Bundle: ${tarGz.length} bytes, ${files.length} files`);

  const conn = new Client();
  conn.on('ready', async () => {
    console.log('\n=== SSH Connected ===\n');
    const sftp = await new Promise((resolve, reject) => {
      conn.sftp((err, sftp) => err ? reject(err) : resolve(sftp));
    });

    try {
      // Upload via SFTP to /tmp (world-writable)
      console.log('[1/4] Uploading bundle via SFTP...');
      await new Promise((resolve, reject) => {
        sftp.writeFile('/tmp/dashboard_deploy.tar.gz', tarGz, err => err ? reject(err) : resolve());
      });
      console.log('  Uploaded.\n');

      // Extract
      console.log('[2/4] Extracting and copying to build context...');
      await exec(conn, 'rm -rf /tmp/dashboard_extract && mkdir -p /tmp/dashboard_extract && cd /tmp/dashboard_extract && tar xzf /tmp/dashboard_deploy.tar.gz');
      const ctx = await exec(conn, 'ls /home/wazuhadmin/daac-soc-ui/ 2>/dev/null || echo NOT_FOUND');
      console.log('  Build context:', ctx.stdout.slice(0, 200));
      await exec(conn, 'cp -rf /tmp/dashboard_extract/dist/* /home/wazuhadmin/daac-soc-ui/dist/ 2>/dev/null || { mkdir -p /home/wazuhadmin/daac-soc-ui/dist && cp -rf /tmp/dashboard_extract/dist/* /home/wazuhadmin/daac-soc-ui/dist/ ; }');
      await exec(conn, 'cp -f /tmp/dashboard_extract/server-pure.js /home/wazuhadmin/daac-soc-ui/server-pure.js');
      await exec(conn, 'cp -f /tmp/dashboard_extract/package.json /home/wazuhadmin/daac-soc-ui/package.json');
      console.log('  Files placed.\n');

      // Rebuild image
      console.log('[3/4] Rebuilding Docker image...');
      const build = await exec(conn, 'cd /home/wazuhadmin/daac-soc-ui && docker build -t daac-soc-ui:latest . 2>&1', 180000);
      console.log('  ' + build.stdout.split('\n').slice(-5).join('\n  '));

      // Get network before stopping
      const netCheck = await exec(conn, 'docker inspect daac-soc-ui --format "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}" 2>/dev/null');
      const network = netCheck.stdout || 'single-node_wazuh';
      console.log('\n  Network:', network);

      // Restart
      console.log('\n[4/4] Restarting container...');
      await exec(conn, 'docker stop daac-soc-ui && docker rm daac-soc-ui', 30000);
      const run = await exec(conn, `docker run -d --name daac-soc-ui --restart always --network ${network} -p 8080:8080 -e OPENSEARCH_HOST=wazuh.indexer -e OPENSEARCH_PORT=9200 -e OPENSEARCH_AUTH="Basic YWRtaW46U2VjcmV0UGFzc3dvcmQ=" -e OPENSEARCH_WRITER_AUTH="Basic YWRtaW46U2VjcmV0UGFzc3dvcmQ=" -e REDIS_URL=redis://soc-redis:6379 -e PRO_ENGINE_ADDR=http://pro-engine:8081 -e DSIEM_ADDR=http://dsiem:8080 -v /var/soc:/var/soc daac-soc-ui:latest`, 30000);
      console.log('  Container ID:', (run.stdout || run.stderr).slice(0, 20));

      // Verify
      await new Promise(r => setTimeout(r, 3000));
      const health = await exec(conn, 'curl -s http://localhost:8080/health -u "soc-admin:SocAdmin2026!" 2>/dev/null');
      console.log('\n  Health:', health.stdout.slice(0, 200));

      const ps = await exec(conn, 'docker ps --format "table {{.Names}}\\t{{.Status}}" 2>/dev/null');
      console.log('\n=== Containers ===\n' + ps.stdout);

      console.log('\n=== DEPLOYED ===');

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
