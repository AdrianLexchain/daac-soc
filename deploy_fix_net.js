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
    // Find networks
    const nets = await exec(conn, 'docker network ls --format "{{.Name}}"');
    console.log('Networks:', nets.stdout);

    // Find network of dsiem container
    const dsiemNet = await exec(conn, 'docker inspect dsiem --format "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}" 2>/dev/null');
    console.log('DSIEM network:', dsiemNet.stdout || dsiemNet.stderr);

    // Remove broken container and recreate
    await exec(conn, 'docker rm -f daac-soc-ui 2>/dev/null');

    const network = dsiemNet.stdout || 'single-node_default';
    console.log('Using network:', network);

    const run = await exec(conn, `docker run -d --name daac-soc-ui --restart always --network ${network} -p 8080:8080 -e OPENSEARCH_HOST=wazuh.indexer -e OPENSEARCH_PORT=9200 -e OPENSEARCH_AUTH="Basic YWRtaW46U2VjcmV0UGFzc3dvcmQ=" -e OPENSEARCH_WRITER_AUTH="Basic YWRtaW46U2VjcmV0UGFzc3dvcmQ=" -e REDIS_URL=redis://soc-redis:6379 -e PRO_ENGINE_ADDR=http://pro-engine:8081 -e DSIEM_ADDR=http://dsiem:8080 -v /var/soc:/var/soc daac-soc-ui:latest 2>&1`);
    console.log('Run:', run.stdout || run.stderr);

    await new Promise(r => setTimeout(r, 5000));

    const logs = await exec(conn, 'docker logs daac-soc-ui 2>&1 | tail -10');
    console.log('\nLogs:', logs.stdout || logs.stderr);

    const health = await exec(conn, 'curl -s http://localhost:8080/health -u "soc-admin:SocAdmin2026!" 2>/dev/null');
    console.log('\nHealth:', health.stdout || health.stderr || 'no response');

    const ps = await exec(conn, 'docker ps --format "table {{.Names}}\\t{{.Status}}" 2>/dev/null');
    console.log('\nContainers:\n' + ps.stdout);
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
