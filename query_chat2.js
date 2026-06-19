const { DatabaseSync } = require('node:sqlite');
const fs = require('fs');

// Try workspace state.vscdb first (smaller, more targeted)
const wsDbPath = 'C:\\Users\\adrian.manole\\AppData\\Roaming\\Qoder\\User\\workspaceStorage\\34c1d8ce0fccb83c4f5b0955e399a4a1\\state.vscdb';

try {
  const db = new DatabaseSync(wsDbPath, { readOnly: true });
  const allKeys = db.prepare('SELECT key, length(value) as vlen FROM ItemTable ORDER BY vlen DESC LIMIT 50').all();
  console.log('=== Workspace state.vscdb - top keys by size ===');
  allKeys.forEach(r => console.log(String(r.vlen).padStart(10) + '  ' + r.key));

  // Get chat-related keys
  const chatKeys = db.prepare(`SELECT key, value FROM ItemTable WHERE key LIKE '%chat%' OR key LIKE '%aicoding%' ORDER BY length(value) DESC`).all();
  console.log('\n=== Chat keys in workspace DB ===');
  chatKeys.forEach(r => {
    const preview = typeof r.value === 'string' ? r.value.substring(0, 120) : '(buffer)';
    console.log(`  [${r.value.length}] ${r.key}: ${preview}`);
  });
} catch(e) {
  console.error('Error reading workspace DB:', e.message);
}
