const { Client } = require('ssh2');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';
const BASE = 'c:\\Users\\adrian.manole\\Downloads\\adrian_soc';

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

async function fix() {
  const dirDir = path.join(BASE, 'release-ui', 'dsiem', 'directives');
  const files = [];
  for (const f of fs.readdirSync(dirDir)) {
    if (f.endsWith('.json')) {
      files.push({ path: f, data: fs.readFileSync(path.join(dirDir, f)) });
    }
  }

  const tar = createTar(files);
  const tarGz = zlib.gzipSync(tar);
  console.log(`Bundle: ${tarGz.length} bytes, ${files.length} files`);

  const conn = new Client();
  conn.on('ready', async () => {
    const sftp = await new Promise((resolve, reject) => {
      conn.sftp((err, sftp) => err ? reject(err) : resolve(sftp));
    });

    try {
      // Step 1: Stop the crashing container completely
      console.log('[1/6] Stopping DSIEM container...');
      await exec(conn, 'docker stop dsiem 2>/dev/null');
      await new Promise(r => setTimeout(r, 3000));
      console.log('  Stopped.\n');

      // Step 2: Remove the old container
      console.log('[2/6] Removing old container...');
      await exec(conn, 'docker rm dsiem 2>/dev/null');
      console.log('  Removed.\n');

      // Step 3: Upload and extract tarball to host
      console.log('[3/6] Uploading directive bundle...');
      await new Promise((resolve, reject) => {
        sftp.writeFile('/tmp/directives.tar.gz', tarGz, err => err ? reject(err) : resolve());
      });
      await exec(conn, 'rm -rf /tmp/dir_extract && mkdir -p /tmp/dir_extract && cd /tmp/dir_extract && tar xzf /tmp/directives.tar.gz');
      const ls = await exec(conn, 'ls -la /tmp/dir_extract/');
      console.log('  Extracted:\n  ' + ls.stdout.split('\n').join('\n  ') + '\n');

      // Step 4: Create a temporary container from the dsiem image to prepare files
      console.log('[4/6] Creating temp container to prepare image...');
      const createRes = await exec(conn, 'docker create --name dsiem-tmp dsiem:latest /bin/true');
      console.log('  ' + createRes.stdout);

      // Copy each directive file into the temp container
      for (const f of files) {
        const cp = await exec(conn, `docker cp /tmp/dir_extract/${f.path} dsiem-tmp:/dsiem/configs/directives_${f.path.replace('.json', '')}.json`);
        console.log(`  Copied: ${f.path} -> directives_${f.path.replace('.json', '')}.json ${cp.stderr || '(ok)'}`);
      }

      // Step 5: Commit the temp container as a new image, then remove temp
      console.log('\n[5/6] Committing new DSIEM image...');
      const commit = await exec(conn, 'docker commit dsiem-tmp dsiem:latest');
      console.log('  ' + (commit.stdout || commit.stderr));
      await exec(conn, 'docker rm dsiem-tmp');
      console.log('  Temp container removed.\n');

      // Step 6: Get env vars and start new container
      console.log('[6/6] Starting new DSIEM container...');
      // Get the original run command/env from the compose
      const inspectOld = await exec(conn, 'cd /home/wazuhadmin/wazuh-docker/single-node && docker compose config --services 2>/dev/null');
      console.log('  Services: ' + inspectOld.stdout);

      // Start DSIEM with known env vars and the logs volume
      const startCmd = `docker run -d --name dsiem --network single-node_default --restart unless-stopped -e ES_ADDR=https://wazuh.indexer:9200 -e ES_USER=admin -e ES_PASS=admin -e WEB_ES_ADDR=https://wazuh.indexer:9200 -e WEB_KBN_ADDR=https://wazuh.dashboard:5601 -v dsiem-logs:/dsiem/logs dsiem:latest`;
      const startRes = await exec(conn, startCmd);
      console.log('  ' + (startRes.stdout || startRes.stderr));

      await new Promise(r => setTimeout(r, 8000));

      // Verify
      const logs = await exec(conn, 'docker logs --tail 20 dsiem 2>&1');
      console.log('\n=== DSIEM LOGS ===');
      console.log(logs.stdout);

      const ps = await exec(conn, 'docker ps --format "table {{.Names}}\\t{{.Status}}" 2>/dev/null');
      console.log('\n=== CONTAINERS ===');
      console.log(ps.stdout);

      // Check alarm types
      const alarms = await exec(conn, `curl -sk -u admin:admin 'https://localhost:9200/siem_alarms-*/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"query":{"range":{"started_at":{"gte":${Math.floor(Date.now()/1000)-120}}}},"aggs":{"by_title":{"terms":{"field":"title.keyword","size":20}}}}'`);
      console.log('\n=== ALARM TYPES (last 2 min) ===');
      console.log(alarms.stdout);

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
fix();
