'use strict';
const http = require('node:http');
function serve(authority) {
  const server = http.createServer(async (req, res) => {
    const port = server.address().port;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (req.method !== 'POST' || req.url !== '/rpc' || req.headers.host !== '127.0.0.1:' + port || req.headers.origin ||
        req.headers['content-type'] !== 'application/json') { res.writeHead(400); res.end('{}'); return; }
    try {
      let size = 0; const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 16384) throw Error('Too large');
        chunks.push(chunk);
      }
      const result = authority.handle(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      res.end(JSON.stringify(result));
    } catch { if (!res.destroyed) { res.writeHead(400); res.end('{}'); } }
  });
  server.requestTimeout = 5000; server.headersTimeout = 5000;
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}
module.exports = { serve };
