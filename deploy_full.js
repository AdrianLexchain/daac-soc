const { Client } = require('ssh2');
const fs = require('fs');
const path = require('path');

const HOST = '10.200.131.63';
const USER = 'wazuhadmin';
const PASS = 'fWGGuwQSf0mFaTQmfglF';
const BASE = 'c:\\Users\\adrian.manole\\Downloads\\adrian_soc';

function exec(conn, cmd, timeout = 60000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timeout')), timeout);
    conn.exec(cmd, (err, stream) => {
      if (err) { clearTimeout(timer); return reject(err); }
      let stdout = '', stderr = '';
      stream.on('data', d => stdout += d.toString());
      stream.stderr.on('data', d => stderr += d.toString());
      stream.on('close', (code) => { clearTimeout(timer); resolve({ stdout: stdout.trim(), stderr: stderr.trim(), code }); });
    });
  });
}

function uploadFile(sftp, localPath, remotePath) {
  return new Promise((resolve, reject) => {
    let data;
    try { data = fs.readFileSync(localPath); } catch(e) { return reject(new Error(`Cannot read ${localPath}: ${e.message}`)); }
    sftp.writeFile(remotePath, data, (err) => {
      if (err) reject(new Error(`Cannot write ${remotePath}: ${err.message}`)); else resolve();
    });
  });
}

function sftpMkdir(sftp, dir) {
  return new Promise((resolve) => {
    sftp.mkdir(dir, (err) => resolve()); // ignore errors (already exists)
  });
}

function sftpList(sftp, dir) {
  return new Promise((resolve) => {
    sftp.readdir(dir, (err, list) => resolve(err ? [] : list));
  });
}

async function uploadDir(sftp, localDir, remoteDir) {
  await sftpMkdir(sftp, remoteDir);
  const entries = fs.readdirSync(localDir, { withFileTypes: true });
  for (const entry of entries) {
    const localPath = path.join(localDir, entry.name);
    const remotePath = remoteDir + '/' + entry.name;
    if (entry.isDirectory()) {
      await uploadDir(sftp, localPath, remotePath);
    } else {
      await uploadFile(sftp, localPath, remotePath);
      console.log(`  Uploaded: ${remotePath}`);
    }
  }
}

const conn = new Client();
conn.on('ready', async () => {
  console.log('=== SSH Connected ===\n');
  
  const sftp = await new Promise((resolve, reject) => {
    conn.sftp((err, sftp) => err ? reject(err) : resolve(sftp));
  });

  try {
    // Step 1: Create /opt/soc directory structure
    console.log('[1/7] Creating directory structure...');
    await exec(conn, 'sudo mkdir -p /opt/soc/dsiem/directives /opt/soc/dsiem/configs /opt/soc/dsiem/logstash/pipeline /opt/soc/dsiem/filebeat /opt/soc/dashboard/dist/assets');
    await exec(conn, 'sudo chown -R wazuhadmin:wazuhadmin /opt/soc');
    await exec(conn, 'chmod -R 755 /opt/soc');
    
    // Step 2: Upload dashboard files
    console.log('[2/7] Uploading dashboard (dist + server-pure.js)...');
    await uploadDir(sftp, path.join(BASE, 'soc_app', 'daac-soc-ui', 'dist'), '/opt/soc/dashboard/dist');
    await uploadFile(sftp, path.join(BASE, 'soc_app', 'daac-soc-ui', 'server-pure.js'), '/opt/soc/dashboard/server-pure.js');
    await uploadFile(sftp, path.join(BASE, 'soc_app', 'daac-soc-ui', 'package.json'), '/opt/soc/dashboard/package.json');
    console.log('  Dashboard uploaded.\n');

    // Step 3: Upload DSIEM configs
    console.log('[3/7] Uploading DSIEM configs...');
    const dsiemBase = path.join(BASE, 'release-ui', 'dsiem');
    if (fs.existsSync(dsiemBase)) {
      // Directives
      const directivesDir = path.join(dsiemBase, 'directives');
      if (fs.existsSync(directivesDir)) {
        for (const f of fs.readdirSync(directivesDir)) {
          await uploadFile(sftp, path.join(directivesDir, f), `/opt/soc/dsiem/directives/${f}`);
          console.log(`  Directive: ${f}`);
        }
      }
      // Configs (assets.json, kingdom.json)
      const configsDir = path.join(dsiemBase, 'configs');
      if (fs.existsSync(configsDir)) {
        for (const f of fs.readdirSync(configsDir)) {
          await uploadFile(sftp, path.join(configsDir, f), `/opt/soc/dsiem/configs/${f}`);
          console.log(`  Config: ${f}`);
        }
      }
      // Logstash
      const logstashConf = path.join(dsiemBase, 'logstash', 'pipeline', '80_siem.conf');
      if (fs.existsSync(logstashConf)) {
        await uploadFile(sftp, logstashConf, '/opt/soc/dsiem/logstash/pipeline/80_siem.conf');
        console.log('  Logstash: 80_siem.conf');
      }
      // Filebeat
      const fbConf = path.join(dsiemBase, 'filebeat', 'filebeat.yml');
      if (fs.existsSync(fbConf)) {
        await uploadFile(sftp, fbConf, '/opt/soc/dsiem/filebeat/filebeat.yml');
        console.log('  Filebeat: filebeat.yml');
      }
      // Dockerfile
      const dockerfile = path.join(dsiemBase, 'Dockerfile.dsiem');
      if (fs.existsSync(dockerfile)) {
        await uploadFile(sftp, dockerfile, '/opt/soc/dsiem/Dockerfile.dsiem');
        console.log('  Dockerfile.dsiem');
      }
    }
    console.log('  DSIEM configs uploaded.\n');

    // Step 4: Upload pro-engine Linux binary
    console.log('[4/7] Uploading pro-engine binary...');
    const peBin = path.join(BASE, 'pro-engine', 'pro-engine-linux');
    if (fs.existsSync(peBin)) {
      await uploadFile(sftp, peBin, '/opt/soc/pro-engine-linux');
      await exec(conn, 'chmod +x /opt/soc/pro-engine-linux');
      console.log('  pro-engine binary uploaded.\n');
    } else {
      console.log('  Skipping (no pro-engine-linux binary found).\n');
    }

    // Step 5: Stop old containers and update docker-compose
    console.log('[5/7] Updating docker-compose with DSIEM services...');
    
    // Remove pro-ui-host-v2 (abandoned v2 project)
    await exec(conn, 'sudo docker stop pro-ui-host-v2 2>/dev/null; sudo docker rm pro-ui-host-v2 2>/dev/null; echo "Removed pro-ui-host-v2"');
    
    // Run the deploy_tool Python script to update docker-compose
    // First upload the deploy script
    await uploadFile(sftp, path.join(BASE, 'deploy_tool', 'add_pro_engine.py'), '/tmp/add_pro_engine.py');
    
    // Check if python3 is available
    const pyCheck = await exec(conn, 'which python3 2>/dev/null || which python 2>/dev/null');
    const pythonCmd = pyCheck.stdout || 'python3';
    console.log(`  Using: ${pythonCmd}`);
    
    // Install PyYAML if needed and run the script
    const pipInstall = await exec(conn, `${pythonCmd} -c "import yaml" 2>&1 || sudo pip3 install pyyaml 2>&1 || pip3 install pyyaml 2>&1`);
    console.log(`  PyYAML check: ${pipInstall.stdout || pipInstall.stderr || 'OK'}`);
    
    const composeUpdate = await exec(conn, `cd /home/wazuhadmin/wazuh-docker/single-node && ${pythonCmd} /tmp/add_pro_engine.py`, 30000);
    console.log(`  Compose update: ${composeUpdate.stdout || composeUpdate.stderr}`);
    
    // Step 6: Rebuild and restart dashboard container
    console.log('[6/7] Restarting dashboard with updated code...');
    
    // Stop the current daac-soc-ui container
    await exec(conn, 'sudo docker stop daac-soc-ui', 30000);
    await exec(conn, 'sudo docker rm daac-soc-ui', 10000);
    
    // Rebuild dashboard Docker image
    // First check what Dockerfile the dashboard uses
    const dashImage = await exec(conn, 'sudo docker images --format "{{.Repository}}:{{.Tag}}" | grep -i "daac-soc\\|soc-ui" | head -3');
    console.log(`  Existing images: ${dashImage.stdout || 'none found'}`);
    
    // Create a simple Dockerfile for the dashboard if needed
    const dashDockerfile = `FROM node:18-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --production redis 2>/dev/null || true
COPY server-pure.js ./
COPY dist/ ./dist/
EXPOSE 8080
CMD ["node", "server-pure.js"]
`;
    // Write Dockerfile via exec since sftp upload path was wrong above
    await exec(conn, `cat > /opt/soc/dashboard/Dockerfile << 'DEOF'
${dashDockerfile}
DEOF`);
    
    // Build the dashboard image
    console.log('  Building dashboard Docker image...');
    const buildResult = await exec(conn, 'sudo docker build -t daac-soc-ui:latest /opt/soc/dashboard/', 120000);
    console.log(`  Build: ${buildResult.stdout.slice(-200) || buildResult.stderr.slice(-200)}`);
    
    // Run the container
    console.log('  Starting dashboard container...');
    const runResult = await exec(conn, `sudo docker run -d \\
      --name daac-soc-ui \\
      --restart always \\
      --network single-node_wazuh \\
      -p 8080:8080 \\
      -e OPENSEARCH_HOST=single-node-wazuh.indexer-1 \\
      -e OPENSEARCH_PORT=9200 \\
      -e OPENSEARCH_AUTH="Basic YWRtaW46U2VjcmV0UGFzc3dvcmQ=" \\
      -e OPENSEARCH_WRITER_AUTH="Basic YWRtaW46U2VjcmV0UGFzc3dvcmQ=" \\
      -e REDIS_URL=redis://soc-redis:6379 \\
      -e PRO_ENGINE_ADDR=http://pro-engine:8081 \\
      -e DSIEM_ADDR=http://dsiem:8080 \\
      -v /var/soc:/var/soc \\
      daac-soc-ui:latest`, 30000);
    console.log(`  Run: ${runResult.stdout || runResult.stderr}`);
    
    // Step 7: Start DSIEM + related services via docker-compose
    console.log('[7/7] Starting DSIEM stack via docker-compose...');
    
    // Check if DSIEM image exists, if not build it
    const dsiemImg = await exec(conn, 'sudo docker images dsiem -q 2>/dev/null');
    if (!dsiemImg.stdout) {
      console.log('  DSIEM image not found. Building from Dockerfile...');
      if (fs.existsSync(path.join(dsiemBase, 'Dockerfile.dsiem'))) {
        await exec(conn, 'sudo docker build -t dsiem:latest -f /opt/soc/dsiem/Dockerfile.dsiem /opt/soc/dsiem/', 300000);
        console.log('  DSIEM image built.');
      } else {
        console.log('  WARNING: No DSIEM Dockerfile found. DSIEM will need manual setup.');
      }
    } else {
      console.log('  DSIEM image already exists.');
    }
    
    // Pull logstash and filebeat images if needed
    console.log('  Pulling Logstash + Filebeat images...');
    await exec(conn, 'sudo docker pull docker.elastic.co/logstash/logstash:7.17.18 2>&1 | tail -1', 120000);
    await exec(conn, 'sudo docker pull docker.elastic.co/beats/filebeat:7.17.18 2>&1 | tail -1', 120000);
    
    // Start the new services via docker-compose
    console.log('  Starting services via docker-compose...');
    const composeUp = await exec(conn, 'cd /home/wazuhadmin/wazuh-docker/single-node && sudo docker-compose up -d dsiem dsiem-filebeat logstash pro-engine 2>&1', 120000);
    console.log(`  Compose up: ${composeUp.stdout || composeUp.stderr}`);
    
    // Final status check
    console.log('\n=== Final Status ===');
    const finalStatus = await exec(conn, 'sudo docker ps --format "table {{.Names}}\\t{{.Status}}" 2>/dev/null || docker ps --format "table {{.Names}}\\t{{.Status}}"');
    console.log(finalStatus.stdout);
    
    // Verify dashboard
    const dashCheck = await exec(conn, 'curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/health -u "soc-admin:SocAdmin2026!" 2>/dev/null');
    console.log(`\nDashboard health: HTTP ${dashCheck.stdout}`);
    
    console.log('\n=== DEPLOYMENT COMPLETE ===');
    console.log('Dashboard: http://10.200.131.63:8080/');
    console.log('Auth: soc-admin / SocAdmin2026!');

  } catch(e) {
    console.error('DEPLOY ERROR:', e.message);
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
