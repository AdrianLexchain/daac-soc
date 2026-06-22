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

async function debug() {
  const conn = new Client();
  conn.on('ready', async () => {
    try {
      // Check container filesystem for directive files
      console.log('=== Container directive listing ===');
      const ls1 = await exec(conn, 'docker exec dsiem ls -la /dsiem/configs/');
      console.log(ls1.stdout || ls1.stderr);

      // Check where config actually loads from
      console.log('\n=== DSIEM binary/config location ===');
      const ls2 = await exec(conn, 'docker exec dsiem ls -la /dsiem/');
      console.log(ls2.stdout || ls2.stderr);

      // Check if directives are in a different path
      console.log('\n=== DSIEM config files (recursive) ===');
      const ls3 = await exec(conn, 'docker exec dsiem find / -name "directives_*" -type f 2>/dev/null | head -20');
      console.log(ls3.stdout || 'NONE FOUND');

      // Try reading rat_usage.json from inside the container
      console.log('\n=== rat_usage.json contents ===');
      const cat1 = await exec(conn, 'docker exec dsiem cat /dsiem/configs/directives_rat_usage.json 2>/dev/null');
      console.log(cat1.stdout || cat1.stderr);

      // Check if any directive file is valid JSON
      console.log('\n=== JSON validation ===');
      const validate = await exec(conn, 'docker exec dsiem sh -c "for f in /dsiem/configs/directives_*.json; do echo CHECKING: $f; head -c 200 $f; echo; done" 2>/dev/null');
      console.log(validate.stdout || validate.stderr);

      // Check environment vars
      console.log('\n=== DSIEM env vars ===');
      const env = await exec(conn, 'docker exec dsiem env 2>/dev/null | grep -i config');
      console.log(env.stdout || env.stderr || 'No CONFIG vars found');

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
debug();
