'use strict';
const http = require('node:http'), fs = require('node:fs'), path = require('node:path');
const BASE = '/keyless-recovery-replacement', COOKIE = 'keyless_recovery_replacement';
const page = '<!doctype html><html><head><meta charset="utf-8"><title>Lost-phone recovery rehearsal</title><link rel="stylesheet" href="'+BASE+'/style.css"></head><body><main><h1>Lost-phone recovery rehearsal</h1><p>This uses a simulated replacement phone and a disposable copy. Your real phone stays trusted.</p><p id="details"></p><p id="status" role="status">Checking your browser…</p><button id="approve" disabled>Continue in the Windows terminal</button><p>Enter your saved recovery code only in the terminal. No phone scan is needed.</p></main><script src="'+BASE+'/client.js"></script></body></html>';
const css = 'body{font:17px system-ui;background:#f7f7fa;color:#111;margin:0;padding:24px}main{max-width:760px;margin:auto}p{line-height:1.5}img{display:block;width:100%;max-width:620px;margin:auto}textarea,input,button{box-sizing:border-box;width:100%;padding:16px;margin:12px 0 24px;border:1px solid #ccc;border-radius:14px;font:inherit}textarea{min-height:140px}button{background:#111;color:white}button:disabled{opacity:.5}label{display:block}';
function createRecoveryReplacementServer(session, svg, { live = false, operation = 'recover' } = {}) {
  let script = fs.readFileSync(path.join(__dirname, '../recovery-replacement-browser.js'), 'utf8');
  let renderedPage = page;
  if (live) {
    renderedPage = page.replaceAll('Lost-phone recovery rehearsal', operation === 'revoke' ? 'Revoke a lost phone' : 'Recover onto a new phone').replace('This uses a simulated replacement phone and a disposable copy. Your real phone stays trusted.', 'LIVE: this changes phone access for this website. Check the details before continuing.').replace('No phone scan is needed.', operation === 'revoke' ? 'Your lost phone is not required.' : 'Approve the request on your new phone.');
    script = fs.readFileSync(path.join(__dirname, '../live-recovery-browser.js'), 'utf8');
    if (operation === 'recover') renderedPage = renderedPage.replace('<p id="status"', '<img id="qr" alt="New phone recovery QR"><label>New phone approval<textarea id="response" maxlength="4096"></textarea></label><p id="status"');
  }
  return http.createServer(async (req, res) => {
    const send = (code, data, type = 'application/json') => { if (!res.destroyed) { res.writeHead(code, { 'Content-Type': type }); res.end(typeof data === 'string' ? data : JSON.stringify(data)); } };
    res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    if (req.headers.host !== 'localhost:4000' || (req.headers.origin && req.headers.origin !== 'http://localhost:4000')) return send(403, { error: 'Wrong origin or host' });
    if (req.method === 'GET') {
      if (req.url === BASE) { res.setHeader('Set-Cookie', COOKIE+'='+session.cookie+'; HttpOnly; SameSite=Strict; Max-Age=300; Path='+BASE); return send(200, renderedPage, 'text/html; charset=utf-8'); }
      if (req.url === BASE+'/context') return send(200, session.publicContext);
      if (req.url === BASE+'/request.svg') return send(200, svg, 'image/svg+xml');
      if (req.url === BASE+'/client.js') return send(200, script, 'application/javascript');
      if (req.url === BASE+'/style.css') return send(200, css, 'text/css');
    }
    if (req.method === 'POST' && req.url === BASE+'/respond') {
      const cookies = (req.headers.cookie || '').split(';').map(item => item.trim()).filter(item => item.startsWith(COOKIE+'='));
      if (req.headers.origin !== 'http://localhost:4000' || !/^application\/json(?:;|$)/i.test(req.headers['content-type'] || '') || cookies.length !== 1 || cookies[0] !== COOKIE+'='+session.cookie) return send(403, { error: 'Original browser required' });
      try {
        const chunks = []; let size = 0;
        for await (const chunk of req) { size += chunk.length; if (size > 8192) return send(413, { error: 'Request too large' }); chunks.push(chunk); }
        return send(200, await session.submit(JSON.parse(Buffer.concat(chunks).toString('utf8')), session.cookie, req.headers.origin));
      } catch { return send(400, { error: 'Recovery setup refused, cancelled or expired' }); }
    }
    return send(404, { error: 'Not found' });
  });
}
module.exports = { createRecoveryReplacementServer };
