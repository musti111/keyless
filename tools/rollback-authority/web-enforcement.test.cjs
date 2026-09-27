'use strict';
const { test } = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), c = require('node:crypto'), vm = require('node:vm'), http = require('node:http');
const { stripTypeScriptTypes } = require('node:module');
const { build } = require('./build-web-fixture.cjs');
const { initializeFixture, openAuthority } = require('./authority.cjs'), { serve } = require('./server.cjs'), { createFixtureClient } = require('./client.cjs');
const p = require('./protocol.cjs');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const express = require(require.resolve('express', { paths: [path.join(repo, 'web-demo')] }));
const sourceFile = build();
const source = stripTypeScriptTypes(fs.readFileSync(sourceFile, 'utf8')).replace(/^import[\s\S]*?from\s+['"][^'"]+['"];\s*/gm, '');
const pem = key => key.export({ type: 'spki', format: 'pem' }), origin = 'http://localhost:4000';
async function fixture() {
  const phone = c.generateKeyPairSync('ed25519'), browser = c.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }), desktop = c.generateKeyPairSync('ed25519'), key = c.generateKeyPairSync('ed25519'), issuer = c.generateKeyPairSync('ed25519');
  const candidate = { credentialId: 'fixture-phone', publicKey: Buffer.from(phone.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
  const document = Buffer.from(JSON.stringify({ version: 1, credentials: [candidate] }));
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-web-anchor-')), filename = path.join(directory, 'trusted-phone-keys.json'); fs.writeFileSync(filename, document);
  const db = path.join(directory, 'authority.sqlite'), scope = 'fixture:web', audience = 'fixture:web-authority', clientId = 'fixture-desktop';
  initializeFixture(db, { scope, audience, clientId, clientKey: pem(desktop.publicKey), issuerKey: pem(issuer.publicKey), revision: p.hash(document) });
  let authority, authorityServer, client;
  async function startAuthority() {
    authority = openAuthority(db, key.privateKey); authorityServer = await serve(authority);
    client = createFixtureClient({ url: 'http://127.0.0.1:' + authorityServer.address().port + '/rpc', audience, clientId, privateKey: desktop.privateKey, authorityPublicKey: pem(key.publicKey) });
  }
  async function stopAuthority() { if (authorityServer) { authorityServer.closeAllConnections(); await new Promise(resolve => authorityServer.close(resolve)); authority.close(); authorityServer = null; } }
  await startAuthority();
  let pause = null;
  const authorityProxy = { async accepts(s, bytes) { const result = await client.accepts(s, bytes); if (pause) { const current = pause; pause = null; current.enter(); await current.wait; } return result; } };
  const app = express(); app.listen = () => {};
  const expressFixture = Object.assign(() => app, { json: express.json });
  const backend = new Map();
  const context = vm.createContext({ Buffer, URL, Date, console: { log() {}, error() {} }, express: expressFixture,
    fs, path, process: { cwd: () => directory, env: { KEYLESS_ISOLATED_SIGNIN_TEST: '1', KEYLESS_TEST_PHONE_TRUST_DIRECTORY: directory } },
    __fixtureAuthority: authorityProxy, __fixtureScope: scope,
    randomBytes: c.randomBytes, createPublicKey: c.createPublicKey, verify: c.verify,
    WEB_APP_ID: 'web-demo', WEB_APP_NAME: 'Web Demo', WEB_APP_ORIGIN: origin,
    signWebAppProof: () => { throw Error('Unexpected app proof'); },
    fetch: async url => { const item = backend.get(decodeURIComponent(url.split('/').pop())); if (!item) throw Error('Unexpected backend call'); return { ok: true, status: 200, text: async () => JSON.stringify(item) }; } });
  vm.runInContext(source, context, { filename: sourceFile });
  const web = http.createServer(app); await new Promise(resolve => web.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + web.address().port;
  async function call(route, options = {}) {
    const result = await fetch(base + route, { ...options, headers: { Origin: origin, 'Content-Type': 'application/json', ...options.headers }, signal: AbortSignal.timeout(5000) });
    return { status: result.status, cookie: result.headers.get('set-cookie'), body: await result.json() };
  }
  function transaction(ttl = 60000) {
    const now = Date.now();
    const tx = { browserBinding: { publicKey: browser.publicKey, cookie: c.randomUUID(), expiresAt: now + 60000 }, browserNonce: c.randomUUID(), transactionId: c.randomUUID(), authId: c.randomUUID(), credentialId: candidate.credentialId,
      challenge: c.randomUUID(), computerDeviceId: 'fixture-pc', computerName: 'Fixture PC', computerPublicKey: 'fixture-public-key', appId: 'web-demo', appName: 'Web Demo', origin,
      createdAt: now, expiresAt: now + ttl, status: 'pending', webSessionId: null };
    const bytes = Buffer.from(JSON.stringify({ type: 'keyless-auth-v1', authId: tx.authId, challenge: tx.challenge, computerDeviceId: tx.computerDeviceId, computerPublicKey: tx.computerPublicKey, appId: tx.appId, appName: tx.appName, origin }));
    backend.set(tx.authId, { ...tx, status: 'approved', approvalSignature: c.sign(null, bytes, phone.privateKey).toString('base64') });
    context.fixtureTransaction = tx; vm.runInContext('pendingWebTransactions.set(fixtureTransaction.transactionId, fixtureTransaction)', context);
    return tx;
  }
  function request(tx) {
    const message = Buffer.from(JSON.stringify({ type: 'keyless-web-redemption-v1', transactionId: tx.transactionId, nonce: tx.browserNonce, origin, method: 'POST', path: '/api/keyless/status' }));
    return { method: 'POST', headers: { Cookie: 'keyless_signin_browser=' + tx.browserBinding.cookie }, body: JSON.stringify({ transactionId: tx.transactionId, browserSignature: c.sign('sha256', message, { key: browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64') }) };
  }
  async function revoke(finish = true) {
    const state = await client.call('read', { scope });
    const next = Buffer.from(JSON.stringify({ version: 1, credentials: [candidate], revoked: [candidate] }));
    const tx = c.randomUUID();
    const ticket = p.seal({ type: 'keyless-anchor-transition-test-v1', audience, scope, clientId, generation: state.generation, revision: state.revision, nextRevision: p.hash(next), transactionId: tx, expiresAt: Date.now() + 60000 }, issuer.privateKey);
    await client.call('prepare', { scope, ticket });
    if (finish) { fs.writeFileSync(filename, next); await client.call('finish', { scope, transactionId: tx, installedRevision: p.hash(next) }); }
  }
  return { document, filename, call, transaction, request, revoke, stopAuthority, startAuthority,
    pauseRead() { let enter, release; const entered = new Promise(resolve => enter = resolve), wait = new Promise(resolve => release = resolve); pause = { enter, wait }; return { entered, release }; },
    close: async () => { web.closeAllConnections(); await new Promise(resolve => web.close(resolve)); await stopAuthority(); } };
}
const sessionOptions = result => ({ headers: { Cookie: result.cookie.split(';')[0] } });
test('isolated actual Web Demo routes allow valid sign-in and phone list', async () => {
  const f = await fixture();
  try {
    const tx = f.transaction(), result = await f.call('/api/keyless/status', f.request(tx));
    assert.equal(result.status, 200); assert(result.cookie);
    assert.equal((await f.call('/api/session', sessionOptions(result))).body.authenticated, true);
    assert.equal((await f.call('/api/phones', sessionOptions(result))).status, 200);
  } finally { await f.close(); }
});
test('revocation blocks pending sign-in and clears an established session', async () => {
  const f = await fixture();
  try {
    const tx = f.transaction(), result = await f.call('/api/keyless/status', f.request(tx)), pending = f.transaction();
    await f.revoke();
    const denied = await f.call('/api/keyless/status', f.request(pending)); assert.equal(denied.status, 401); assert(!denied.cookie);
    assert.equal((await f.call('/api/phones', sessionOptions(result))).status, 401);
    assert.equal((await f.call('/api/session', sessionOptions(result))).body.authenticated, false);
  } finally { await f.close(); }
});
test('restoring old trust cannot recreate a web session', async () => {
  const f = await fixture();
  try {
    const tx = f.transaction(), result = await f.call('/api/keyless/status', f.request(tx));
    await f.revoke(); fs.writeFileSync(f.filename, f.document);
    const pending = f.transaction(), denied = await f.call('/api/keyless/status', f.request(pending));
    assert.equal(denied.status, 401); assert(!denied.cookie);
    assert.equal((await f.call('/api/session', sessionOptions(result))).body.authenticated, false);
  } finally { await f.close(); }
});
test('pending trust transition blocks both sign-in and session access', async () => {
  const f = await fixture();
  try {
    const tx = f.transaction(), result = await f.call('/api/keyless/status', f.request(tx));
    await f.revoke(false);
    assert.equal((await f.call('/api/session', sessionOptions(result))).body.authenticated, false);
    const pending = f.transaction(); assert.equal((await f.call('/api/keyless/status', f.request(pending))).status, 401);
  } finally { await f.close(); }
});
test('authority outage denies access without reviving old session after recovery', async () => {
  const f = await fixture();
  try {
    const tx = f.transaction(), result = await f.call('/api/keyless/status', f.request(tx));
    await f.stopAuthority();
    assert.equal((await f.call('/api/session', sessionOptions(result))).body.authenticated, false);
    const pending = f.transaction(); assert.equal((await f.call('/api/keyless/status', f.request(pending))).status, 401);
    await f.startAuthority();
    assert.equal((await f.call('/api/session', sessionOptions(result))).body.authenticated, false);
  } finally { await f.close(); }
});
test('async authority check cannot undo concurrent logout', async () => {
  const f = await fixture();
  try {
    const tx = f.transaction(), result = await f.call('/api/keyless/status', f.request(tx));
    const pause = f.pauseRead(), checking = f.call('/api/session', sessionOptions(result)); await pause.entered;
    const logout = await f.call('/api/logout', { ...sessionOptions(result), method: 'POST' }); assert.equal(logout.status, 200);
    pause.release(); assert.equal((await checking).body.authenticated, false);
  } finally { await f.close(); }
});
test('parallel redemption still issues only one cookie with async authority checks', async () => {
  const f = await fixture();
  try {
    const tx = f.transaction(), request = f.request(tx);
    const results = await Promise.all([f.call('/api/keyless/status', request), f.call('/api/keyless/status', request)]);
    assert.equal(results.filter(result => result.cookie).length, 1);
    assert.equal(results.filter(result => result.status === 200).length, 1);
  } finally { await f.close(); }
});
test('approval expiring during authority wait cannot mint a session', async () => {
  const f = await fixture();
  try {
    const tx = f.transaction(1000), pause = f.pauseRead();
    const checking = f.call('/api/keyless/status', f.request(tx)); await pause.entered;
    await new Promise(resolve => setTimeout(resolve, Math.max(1, tx.expiresAt - Date.now() + 30)));
    pause.release(); const result = await checking;
    assert.equal(result.status, 401); assert(!result.cookie);
  } finally { await f.close(); }
});
