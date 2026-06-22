const { Client } = require('ssh2');
function exec(conn, cmd, timeout=30000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timeout')), timeout);
    conn.exec(cmd, (err, stream) => {
      if (err) { clearTimeout(t); return reject(err); }
      let stdout='', stderr='';
      stream.on('data', d => stdout += d.toString());
      stream.stderr.on('data', d => stderr += d.toString());
      stream.on('close', code => { clearTimeout(t); resolve({stdout:stdout.trim(), stderr:stderr.trim(), code}); });
    });
  });
}
const conn = new Client();
conn.on('ready', async () => {
  try {
    // 1. DSIEM container mounts and env
    console.log('=== DSIEM container config ===');
    const dsiemConfig = await exec(conn, 'docker inspect dsiem --format "{{json .Mounts}}" 2>/dev/null');
    console.log('Mounts:', dsiemConfig.stdout.slice(0, 2000) || dsiemConfig.stderr);
    const dsiemEnv = await exec(conn, 'docker inspect dsiem --format "{{json .Config.Env}}" 2>/dev/null');
    console.log('Env:', dsiemEnv.stdout.slice(0, 1000) || dsiemEnv.stderr);

    // 2. Find directive files inside container
    console.log('\n=== DSIEM directive locations ===');
    const find1 = await exec(conn, 'docker exec dsiem find / -name "*.json" -path "*directive*" 2>/dev/null');
    console.log('Find directives:', find1.stdout || find1.stderr);
    const find2 = await exec(conn, 'docker exec dsiem find / -name "*.json" 2>/dev/null | head -30');
    console.log('All JSON files:', find2.stdout || find2.stderr);

    // 3. Check /home/dsiem directory structure
    console.log('\n=== DSIEM home dir ===');
    const home = await exec(conn, 'docker exec dsiem ls -laR /home/dsiem/ 2>/dev/null | head -40');
    console.log(home.stdout || home.stderr);

    // 4. Check DSIEM docker-compose entry
    console.log('\n=== Docker-compose DSIEM section ===');
    const compose = await exec(conn, 'cat /home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml 2>/dev/null');
    // Extract dsiem section
    const lines = compose.stdout.split('\n');
    let inDsiem = false;
    let dsiemSection = [];
    for (const line of lines) {
      if (line.match(/^\s+dsiem:/)) inDsiem = true;
      if (inDsiem && line.match(/^\s{2}\w/) && !line.match(/^\s+dsiem:/)) inDsiem = false;
      if (inDsiem) dsiemSection.push(line);
    }
    console.log(dsiemSection.join('\n'));

    // 5. Check what alarm-shipper does (it might be the one writing alarms)
    console.log('\n=== alarm-shipper config ===');
    const shipperCompose = await exec(conn, 'cat /home/wazuhadmin/wazuh-docker/single-node/docker-compose.yml 2>/dev/null');
    const lines2 = shipperCompose.stdout.split('\n');
    let inShipper = false;
    let shipperSection = [];
    for (const line of lines2) {
      if (line.match(/^\s+alarm-shipper:/)) inShipper = true;
      if (inShipper && line.match(/^\s{2}\w/) && !line.match(/^\s+alarm-shipper:/)) inShipper = false;
      if (inShipper) shipperSection.push(line);
    }
    console.log(shipperSection.join('\n'));

    // 6. Check siem_events for plugin_id field existence
    console.log('\n=== siem_events field mapping ===');
    const mapping = await exec(conn, `curl -sk https://localhost:9200/siem_events/_mapping -u "admin:SecretPassword" 2>/dev/null | python3 -m json.tool 2>/dev/null || curl -sk https://localhost:9200/siem_events/_mapping -u "admin:SecretPassword" 2>/dev/null`);
    console.log(mapping.stdout.slice(0, 3000) || mapping.stderr);

    // 7. Check if pro-engine is sending plugin_id to DSIEM
    console.log('\n=== pro-engine config ===');
    const peConfig = await exec(conn, 'docker inspect pro-engine --format "{{json .Config.Env}}" 2>/dev/null');
    console.log('pro-engine env:', peConfig.stdout || peConfig.stderr);
    const peMounts = await exec(conn, 'docker inspect pro-engine --format "{{json .Mounts}}" 2>/dev/null');
    console.log('pro-engine mounts:', peMounts.stdout.slice(0, 1000) || peMounts.stderr);

    // 8. Check wazuh-alerts for actual rule types (with better query)
    console.log('\n=== Wazuh alerts rule distribution ===');
    const rules = await exec(conn, `curl -sk https://localhost:9200/wazuh-alerts-4.x-*/_search -u "admin:SecretPassword" -H "Content-Type: application/json" -d '{"size":0,"aggs":{"by_rule":{"terms":{"field":"rule.description.keyword","size":20}}}}' 2>/dev/null`);
    console.log(rules.stdout.slice(0, 2000) || rules.stderr);

  } catch(e) {
    console.error('Error:', e.message);
  }
  conn.end();
});
conn.connect({ host: '10.200.131.63', port: 22, username: 'wazuhadmin', password: 'fWGGuwQSf0mFaTQmfglF', readyTimeout: 15000,
  algorithms: {
    kex: ['ecdh-sha2-nistp256','ecdh-sha2-nistp384','ecdh-sha2-nistp521','diffie-hellman-group14-sha256','diffie-hellman-group14-sha1','diffie-hellman-group-exchange-sha256'],
    serverHostKey: ['ssh-ed25519','ecdsa-sha2-nistp256','rsa-sha2-512','rsa-sha2-256','ssh-rsa']
  }
});
