const { DatabaseSync } = require('node:sqlite');

const dbPath = process.argv[2] || 'C:\\Users\\adrian.manole\\AppData\\Roaming\\Qoder\\User\\globalStorage\\state.vscdb';
const db = new DatabaseSync(dbPath, { readOnly: true });

// List all chat-related keys with their sizes
const stmt = db.prepare(`SELECT key, length(value) as vlen FROM ItemTable WHERE key LIKE '%chat%' ORDER BY vlen DESC LIMIT 40`);
const rows = stmt.all();
console.log('=== Chat-related keys (by size) ===');
rows.forEach(r => console.log(String(r.vlen).padStart(10) + '  ' + r.key));

// Print the ChatSessionStore index
console.log('\n=== ChatSessionStore.index ===');
const indexStmt = db.prepare(`SELECT value FROM ItemTable WHERE key = 'chat.ChatSessionStore.index'`);
const indexRow = indexStmt.get();
if (indexRow) {
  try {
    const data = JSON.parse(indexRow.value);
    console.log(JSON.stringify(data, null, 2).substring(0, 3000));
  } catch(e) {
    console.log('Raw:', indexRow.value.substring(0, 500));
  }
}
