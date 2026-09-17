'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const { webcrypto } = require('node:crypto');
const { fixture } = require('./recovery-replacement.cjs');
const { createRecoveryReplacementServer } = require('../shared/recovery-replacement-server.cjs');
(async () => {
  const f = await fixture(), adapter = { ...f.session, submit: (body, cookie, origin) => f.session.submit({ ...body, phoneSignature: f.body.phoneSignature }, cookie, origin) }, server = createRecoveryReplacementServer(f.session, '', {live:true,operation:'recover'});
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const url = 'http://127.0.0.1:' + server.address().port, base = '/keyless-recovery-replacement';
    const headers = { host: 'localhost:4000', origin: 'http://localhost:4000', 'content-type': 'application/json', cookie: 'keyless_recovery_replacement=' + f.session.cookie };
    const request = (route, options = {}) => new Promise((resolve, reject) => {
      const req = require('node:http').request(url + route, { method: options.method || 'GET', headers: { host: 'localhost:4000', ...options.headers } }, res => {
        const chunks = []; res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => resolve(new Response(Buffer.concat(chunks), { status: res.statusCode,
          headers: Object.fromEntries(Object.entries(res.headers).map(([key, value]) => [key, Array.isArray(value) ? value.join(', ') : value])) })));
      }); req.on('error', reject); req.end(options.body);
    });
    const page = await request(base); assert.equal(page.status, 200); assert.match(page.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
    assert.match(await page.text(), /LIVE/);
    const post = overrides => request(base + '/respond', { method: 'POST', body: JSON.stringify(f.body), headers: { ...headers, ...overrides } });
    assert.equal((await post({ host: 'evil.test' })).status, 403);
    assert.equal((await post({ origin: 'http://evil.test' })).status, 403);
    assert.equal((await post({ cookie: '' })).status, 403);
    assert.equal((await post({ cookie: headers.cookie + '; ' + headers.cookie })).status, 403);
    assert.equal((await request(base + '/respond', { method: 'POST', headers, body: 'x'.repeat(8193) })).status, 413);
    assert.equal(f.calls(), 0);
    const privateKey = await webcrypto.subtle.importKey('pkcs8', f.browser.privateKey.export({ format: 'der', type: 'pkcs8' }), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const client = { ...f.options.registeredBrowser, privateKey };
    let click, exports = 0, signs = 0;
    const elements = Object.fromEntries(['status', 'approve', 'details', 'response', 'code', 'qr'].map(id => [id, { disabled: true, value: '', textContent: '', addEventListener: (_, fn) => { click = fn; } }]));
    elements.response.value = JSON.stringify({type:'keyless-recovery-replacement-response-v1',transactionId:f.context.transactionId,credentialId:f.context.candidate.credentialId,signature:f.body.phoneSignature}); elements.code.value = f.body.code;
    const db = { close() {}, transaction: (name, mode) => {
      assert.equal(name, 'client'); assert.equal(mode, 'readonly');
      return { objectStore: () => ({ get: key => { assert.equal(key, 'active'); const result = { result: client }; setImmediate(() => result.onsuccess()); return result; } }) };
    } };
    const indexedDB = { databases: async () => [{ name: 'keyless-browser-agent-v1' }], open: () => { const result = { result: db }; setImmediate(() => result.onsuccess()); return result; } };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../live-recovery-browser.js'), 'utf8'), {
      document: { getElementById: id => elements[id] }, location: { origin: 'http://localhost:4000' }, indexedDB,
      CryptoKey: privateKey.constructor, TextEncoder, Uint8Array, btoa: value => Buffer.from(value, 'binary').toString('base64'),
      crypto: { subtle: { importKey: webcrypto.subtle.importKey.bind(webcrypto.subtle), digest: webcrypto.subtle.digest.bind(webcrypto.subtle),
        exportKey: (format, key) => { assert.equal(key.type, 'public'); exports++; return webcrypto.subtle.exportKey(format, key); },
        sign: (algorithm, key, bytes) => { assert.equal(key, privateKey); assert.equal(key.extractable, false); signs++; return webcrypto.subtle.sign(algorithm, key, bytes); } } },
      fetch: (route, options = {}) => request(route, { ...options, headers: { ...headers, ...options.headers } }),
    });
    const deadline = Date.now() + 3000;
    while (elements.approve.disabled && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(elements.approve.disabled, false, elements.status.textContent); await click();
    assert.match(elements.status.textContent, /^SUCCESS:/); assert.equal(signs, 1); assert.equal(exports, 1); assert.equal(f.calls(), 1);
    assert.equal(f.store.snapshot().recovery.length, 1);
    assert.equal((await post({})).status, 400);
    assert(!(await (await request(base + '/context')).text()).includes(f.oldCode));
    console.log('PASS: actual HTTP/browser script enforces origin/cookie/body limits, uses existing non-exportable browser key, completes simulated phone recovery once and never receives recovery secret.');
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
})().catch(error => { console.error(error); process.exitCode = 1; });
