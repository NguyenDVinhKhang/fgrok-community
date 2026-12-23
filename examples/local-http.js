'use strict';
const http = require('node:http');
const port = Number(process.env.FGROK_DEMO_PORT || 3000);
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true, path: req.url }));
});
server.listen(port, '127.0.0.1', () => console.log('FGrok demo backend: http://127.0.0.1:' + server.address().port));
