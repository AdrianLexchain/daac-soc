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

async function deploy() {
  const dirDir = path.join(BASE, 'release-ui', 'dsiem', 'directives');
  const files = [];
  for (const f of fs.readdirSync(dirDir)) {
    if (f.endsWith('.json')) {
      files.push({ path: f, data: fs.readFileSync(path.join(dirDir, f)) });
    }
  }
  console.log(`Directives to deploy: ${files.map(f => f.path).join(', ')}`);

  const tar = createTar(files);
  const tarGz = zlib.gzipSync(tar);
  console.log(`Bundle: ${tarGz.length} bytes`);

  const conn = new Client();
  conn.on('ready', async () => {
    console.log('=== SSH Connected ===\n');
    const sftp = await new Promise((resolve, reject) => {
      conn.sftp((err, sftp) => err ? reject(err) : resolve(sftp));
    });

    try {
      // Upload tarball
      console.log('[1/3] Uploading directive bundle...');
      await new Promise((resolve, reject) => {
        sftp.writeFile('/tmp/directives.tar.gz', tarGz, err => err ? reject(err) : resolve());
      });
      console.log('  Uploaded.\n');

      // Extract and copy to DSIEM container
      console.log('[2/3] Installing directives...');
      await exec(conn, 'rm -rf /tmp/dir_extract && mkdir -p /tmp/dir_extract && cd /tmp/dir_extract && tar xzf /tmp/directives.tar.gz');

      // Copy each directive into the running DSIEM container
      for (const f of files) {
        const cp = await exec(conn, `docker cp /tmp/dir_extract/${f.path} dsiem:/dsiem/configs/directives_${f.path.replace('.json', '')}.json`);
        console.log(`  ${f.path}: ${cp.stderr || 'ok'}`);
      }

      // Also copy kingdom.json and assets if not already there
      const kingdomPath = path.join(BASE, 'release-ui', 'dsiem', 'configs', 'kingdom.json');
      if (fs.existsSync(kingdomPath)) {
        await exec(conn, `docker cp ${kingdomPath} dsiem:/dsiem/configs/kingdom.json 2>/dev/null`);
      }

      // List what's in DSIEM now
      console.log('\n  DSIEM configs:');
      const list = await exec(conn, 'docker exec dsiem ls -la /dsiem/configs/directives_* 2>/dev/null');
      console.log('  ' + (list.stdout || list.stderr).split('\n').join('\n  '));

      // Restart DSIEM to reload directives
      console.log('\n[3/3] Restarting DSIEM...');
      await exec(conn, 'docker restart dsiem', 30000);
      await new Promise(r => setTimeout(r, 10000));

      const dsiemHealth = await exec(conn, 'curl -s http://localhost:8082/health 2>/dev/null');
      console.log('  DSIEM health:', dsiemHealth.stdout || dsiemHealth.stderr);

      const ps = await exec(conn, 'docker ps --format "table {{.Names}}\\t{{.Status}}" 2>/dev/null');
      console.log('\n=== Containers ===\n' + ps.stdout);

      console.log('\n=== DIRECTIVES DEPLOYED ===');
      console.log('Total directive files:', files.length);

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
