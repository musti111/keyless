'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { generateKeyPairSync } = require('node:crypto');
const http = require('node:http');
const { spawnSync, spawn } = require('node:child_process');
const { initializeFixture, openAuthority } = require('./authority.cjs');
const { serve } = require('./server.cjs');
const { createFixtureClient } = require('./client.cjs');
const p = require('./protocol.cjs');
function keys() { const k = generateKeyPairSync('ed25519'); return { privateKey: k.privateKey, publicKey: k.publicKey.export({ type: 'spki', format: 'pem' }) }; }
test('disposable authority over HTTP with persistent SQLite', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-anchor-fixture-'));
  const filename = path.join(directory, 'authority.sqlite');
  const desktop = keys(), issuer = keys(), authorityKey = keys(), intruder = keys();
  const scope = 'fixture:account-1', audience = 'fixture:authority-1', clientId = 'desktop-1';
  const oldBytes = Buffer.from('fixture old phone; old recovery verifier');
  const nextBytes = Buffer.from('fixture new phone; rotated verifier');
  initializeFixture(filename, { audience, scope, clientId, clientKey: desktop.publicKey, issuerKey: issuer.publicKey, revision: p.hash(oldBytes) });
  let authority, server, client, url;
  async function start() {
    authority = openAuthority(filename, authorityKey.privateKey);
    server = await serve(authority); url = 'http://127.0.0.1:' + server.address().port + '/rpc';
    client = createFixtureClient({ url, audience, clientId, privateKey: desktop.privateKey, authorityPublicKey: authorityKey.publicKey });
  }
  async function stop() { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); authority.close(); }
  function req(action, args, overrides = {}, key = desktop.privateKey) {
    const envelope = p.request(key, audience, clientId, action, args);
    return p.seal({ ...JSON.parse(envelope.payload), ...overrides }, key);
  }
  async function post(envelope, headers = {}) {
    return fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(envelope), signal: AbortSignal.timeout(3000) });
  }
  function ticket(overrides = {}, key = issuer.privateKey) {
    return p.seal({ type: 'keyless-anchor-transition-test-v1', audience, scope, clientId, generation: 0, revision: p.hash(oldBytes), nextRevision: p.hash(nextBytes), transactionId: 'change-1', expiresAt: Date.now() + 60000, ...overrides }, key);
  }
  await start();
  try {
    await t.test('valid current bytes only', async () => {
      assert(await client.accepts(scope, oldBytes)); assert(!await client.accepts(scope, nextBytes));
    });
    await t.test('signed read replies bind fresh requests', async () => {
      const a = req('read', { scope }), b = req('read', { scope });
      const reply = await (await post(a)).json();
      assert.equal(p.response(reply, authorityKey.publicKey, a).generation, 0);
      assert.throws(() => p.response(reply, authorityKey.publicKey, b));
      assert.throws(() => p.response(reply, intruder.publicKey, a));
      assert.throws(() => p.response(reply, authorityKey.publicKey, a, Date.now() + 60000));
    });
    await t.test('wrong signature, scope, audience, time and extra fields refused', async () => {
      for (const request of [req('read', { scope }, {}, intruder.privateKey), req('read', { scope: 'fixture:other' }), req('read', { scope }, { audience: 'fixture:other' }), req('read', { scope }, { issuedAt: Date.now() - 60000 }), req('read', { scope }, { issuedAt: Date.now() + 60000 }), req('read', { scope, extra: true })]) assert.equal((await post(request)).status, 400);
    });
    await t.test('replayed request denied including after restart', async () => {
      const request = req('read', { scope });
      assert.equal((await post(request)).status, 200);
      assert.equal((await post(request)).status, 400);
      await stop(); await start();
      assert.equal((await post(request)).status, 400);
    });
    await t.test('browser-origin and wrong-host requests refused', async () => {
      assert.equal((await post(req('read', { scope }), { Origin: 'https://example.com' })).status, 400);
      const status = await new Promise((resolve, reject) => {
        const request = http.request(url, { method: 'POST', headers: { Host: 'example.com', 'Content-Type': 'application/json' } }, reply => { reply.resume(); reply.on('end', () => resolve(reply.statusCode)); });
        request.on('error', reject); request.end(JSON.stringify(req('read', { scope })));
      });
      assert.equal(status, 400);
    });
    await t.test('missing or desktop-forged approval cannot advance trust', async () => {
      for (const approval of [ticket({}, desktop.privateKey), ticket({ expiresAt: Date.now() - 1 }), ticket({ scope: 'fixture:other' }), ticket({ nextRevision: 'bad' })]) {
        await assert.rejects(client.call('prepare', { scope, ticket: approval }));
      }
      assert(await client.accepts(scope, oldBytes));
    });
    const approval = ticket();
    await t.test('prepare durable; neither backup nor candidate usable while pending', async () => {
      assert.equal((await client.call('prepare', { scope, ticket: approval })).phase, 'pending');
      assert(!await client.accepts(scope, oldBytes)); assert(!await client.accepts(scope, nextBytes));
      await stop(); await start();
      assert(!await client.accepts(scope, oldBytes)); assert(!await client.accepts(scope, nextBytes));
    });
    await t.test('lost prepare response retries same ticket; competing change denied', async () => {
      assert.equal((await client.call('prepare', { scope, ticket: approval })).phase, 'pending');
      await assert.rejects(client.call('prepare', { scope, ticket: ticket({ transactionId: 'competitor', nextRevision: p.hash('other') }) }));
    });
    await t.test('incorrect resumption cannot reactivate old trust', async () => {
      await assert.rejects(client.call('finish', { scope, transactionId: 'wrong', installedRevision: p.hash(nextBytes) }));
      await assert.rejects(client.call('finish', { scope, transactionId: 'change-1', installedRevision: p.hash(oldBytes) }));
      assert(!await client.accepts(scope, oldBytes));
    });
    await t.test('finish forward; retry does not increment generation twice', async () => {
      for (let i = 0; i < 2; i++) assert.equal((await client.call('finish', { scope, transactionId: 'change-1', installedRevision: p.hash(nextBytes) })).generation, 1);
      assert(await client.accepts(scope, nextBytes)); assert(!await client.accepts(scope, oldBytes));
    });
    await t.test('restart preserves old backup refusal', async () => {
      await stop(); await start();
      assert(!await client.accepts(scope, oldBytes)); assert(await client.accepts(scope, nextBytes));
    });
    await t.test('process exits inside SQLite transaction without exposing half update', async () => {
      const crashed = spawnSync(process.execPath, [path.join(__dirname, 'fault-worker.cjs'), filename], { encoding: 'utf8', timeout: 5000 });
      assert.equal(crashed.status, 17, crashed.stderr);
      assert(await client.accepts(scope, nextBytes)); assert(!await client.accepts(scope, oldBytes));
    });
    await t.test('stale approval, reused revision and reused transaction refused', async () => {
      for (const approval of [ticket(), ticket({ generation: 1, revision: p.hash(nextBytes), transactionId: 'new', nextRevision: p.hash(oldBytes) }), ticket({ generation: 1, revision: p.hash(nextBytes), nextRevision: p.hash('third') })]) await assert.rejects(client.call('prepare', { scope, ticket: approval }));
      assert(await client.accepts(scope, nextBytes));
    });
    await t.test('concurrent competing updates commit one pending revision', async () => {
      // Independent processes/connections contend on the same SQLite transaction.
      const results = await Promise.all(Array.from({ length: 8 }, (_, i) => new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [path.join(__dirname, 'race-worker.cjs'), filename], { stdio: ['pipe', 'pipe', 'pipe'] });
        let output = ''; child.stdout.on('data', chunk => output += chunk); child.stderr.resume();
        child.on('error', reject); child.on('exit', status => resolve({ status, output }));
        child.stdin.end(JSON.stringify({ signingKey: authorityKey.privateKey.export({ type: 'pkcs8', format: 'pem' }), envelope: req('prepare', { scope, ticket: ticket({ generation: 1, revision: p.hash(nextBytes), nextRevision: p.hash('parallel-' + i), transactionId: 'parallel-' + i }) }) }));
      })));
      assert.equal(results.filter(r => r.status === 0).length, 1, JSON.stringify(results));
      assert.equal(results.filter(r => r.status === 2).length, 7, JSON.stringify(results));
      assert(!await client.accepts(scope, nextBytes));
    });
    await t.test('service unavailable has no successful-read fallback', async () => {
      await stop(); server = null;
      assert(!await client.accepts(scope, oldBytes)); assert(!await client.accepts(scope, nextBytes));
    });
    await t.test('missing authority never creates database or bootstrap', () => {
      const missing = path.join(directory, 'missing.sqlite');
      assert.throws(() => openAuthority(missing, authorityKey.privateKey)); assert(!fs.existsSync(missing));
      assert.throws(() => initializeFixture(filename, { audience, scope, clientId, clientKey: desktop.publicKey, issuerKey: issuer.publicKey, revision: p.hash(oldBytes) }));
    });
  } finally {
    if (server) await stop();
    // Keep test DB under a generated temp directory for examination, not live trust.
    console.log('Disposable authority fixture: ' + directory);
  }
});
