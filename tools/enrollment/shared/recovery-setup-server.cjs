'use strict';
const http = require('node:http'), fs = require('node:fs'), path = require('node:path');
const BASE = '/keyless-recovery-setup', COOKIE = 'keyless_recovery_setup';
const page = '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Recovery setup rehearsal</title><link rel="stylesheet" href="'+BASE+'/style.css"></head><body><main><h1>Recovery setup rehearsal</h1><p>This saves only a disposable test copy. The test code cannot recover your live account.</p><img id="qr" alt="Recovery setup QR"><p id="status" role="status">Checking your browser…</p><label>Phone approval<textarea id="response" maxlength="4096" spellcheck="false"></textarea></label><label>Local setup code<input id="code" inputmode="numeric" maxlength="8" autocomplete="off"></label><button id="approve" disabled>Verify and continue in the terminal</button></main><script src="'+BASE+'/client.js"></script></body></html>';
const css = 'body{font:17px system-ui;background:#f7f7fa;color:#111;margin:0;padding:24px}main{max-width:760px;margin:auto}p{line-height:1.5}img{display:block;width:100%;max-width:620px;margin:auto}textarea,input,button{box-sizing:border-box;width:100%;padding:16px;margin:12px 0 24px;border:1px solid #ccc;border-radius:14px;font:inherit}textarea{min-height:140px}button{background:#111;color:white}button:disabled{opacity:.5}label{display:block}';
function createRecoverySetupServer(session, svg, { live = false, operation = 'recover' } = {}) {
  let script = fs.readFileSync(path.join(__dirname, '../recovery-setup-browser.js'), 'utf8');
  let renderedPage = page;
  if (live) { renderedPage = page.replaceAll('Recovery setup rehearsal', 'Enable live recovery').replace('This saves only a disposable test copy. The test code cannot recover your live account.', 'This enables real recovery for your selected phone. Save the recovery code privately.'); script = script.replace('Save the rehearsal recovery code', 'Save the live recovery code'); script = script.replace('PASS: recovery-code setup verified and saved in the disposable test store. Your live recovery settings are unchanged.', 'SUCCESS: live recovery enabled. Keep your saved recovery code private.'); }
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
module.exports = { createRecoverySetupServer };
