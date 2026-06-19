const p = require('path');
const fs = require('fs');
console.log('DIR=', __dirname);
console.log('JOIN=', p.join('/app/dist', 'index.html'));
fs.access('/app/dist/index.html', fs.constants.F_OK, (e) => console.log('ACCESS:', e ? e.code : 'OK'));
fs.readFile('/app/dist/index.html', 'utf8', (e, d) => console.log('READ:', e ? e.code : 'len=' + d.length));
