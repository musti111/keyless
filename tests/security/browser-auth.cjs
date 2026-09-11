const { repoFile } = require('./paths.cjs');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const http = require('node:http');
const assert = require('node:assert/strict');
const { stripTypeScriptTypes } = require('node:module');

async function main() {
  const source = fs.readFileSync(repoFile('desktop/src/web-agent.ts'), 'utf8');
  // Load the production handler unchanged; substitute only environment dependencies
  // and omit its fixed-port startup so the running user's agent stays untouched.
  const start = source.indexOf('const server =');
  assert.ok(start > 0);
  const handlerSource = stripTypeScriptTypes(source.slice(0, start))
    .replace(/^import[\s\S]*?from\s+['"][^'"]+['"];\s*/gm, '');
  const desktop = crypto.generateKeyPairSync('ed25519');
  const browser = await crypto.webcrypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  assert.equal(browser.privateKey.extractable, false);
  const publicKeyJwk = await crypto.webcrypto.subtle.exportKey('jwk', browser.publicKey);
  const origin = 'http://localhost:4000';
  const clientId = crypto.randomUUID();
  const identity = { deviceId: crypto.randomUUID(), deviceName: 'Replay test fixture', publicKey: desktop.publicKey.export({ type: 'spki', format: 'pem' }) };
  const memoryFiles = new Map([
    ['web-browser-client.json', JSON.stringify({ version: 1, clientId, origin, publicKeyJwk, registeredAt: Date.now() })],
    ['desktop-private.pem', desktop.privateKey.export({ type: 'pkcs8', format: 'pem' })],
  ]);
  let signatures = 0;
  const clock = { now: Date.now() };
  class TestDate extends Date { static now() { return clock.now; } }
  const context = vm.createContext({
    Date: TestDate, Buffer, URL, path, process: { cwd: () => path.resolve('/keyless-test-fixture') },
    fs: {
      existsSync: file => memoryFiles.has(path.basename(file)),
      readFileSync: file => { const data = memoryFiles.get(path.basename(file)); if (data === undefined) throw new Error('Unexpected fixture read'); return data; },
    },
    getDesktopIdentity: () => identity,
    createHash: crypto.createHash, createPublicKey: crypto.createPublicKey,
    randomBytes: crypto.randomBytes, randomInt: crypto.randomInt,
    timingSafeEqual: crypto.timingSafeEqual, verify: crypto.verify,
    sign: (...args) => { signatures++; return crypto.sign(...args); },
    console: { log() {}, error() {} },
  });
  vm.runInContext(handlerSource, context);
  const handler = vm.runInContext('handleRequest', context);
  const server = http.createServer((req, res) => { void handler(req, res); });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const base = `http://127.0.0.1:${server.address().port}`;
  async function post(route, body, headers = {}) {
    const response = await fetch(base + route, { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json', ...headers }, body, signal: AbortSignal.timeout(5000) });
    return { status: response.status, body: await response.json() };
  }
  async function signedRequest() {
    const result = await post('/browser/challenge', JSON.stringify({ clientId }));
    assert.equal(result.status, 200);
    const challenge = result.body;
    const proof = { proofId: crypto.randomUUID(), challenge: crypto.randomBytes(32).toString('base64url'), computerDeviceId: identity.deviceId, computerPublicKey: identity.publicKey, appId: 'web-demo', appName: 'Web Demo', origin, expiresAt: clock.now + 60000 };
    const body = JSON.stringify(proof);
    // Independent implementation of the browser protocol, using WebCrypto.
    const message = JSON.stringify({ type: 'keyless-browser-agent-request-v1', challengeId: challenge.challengeId, nonce: challenge.nonce, clientId, origin, method: 'POST', path: '/sign-desktop-proof', bodySha256: crypto.createHash('sha256').update(body).digest('base64url') });
    const signature = await crypto.webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, browser.privateKey, Buffer.from(message));
    return { proof, body, message, challenge, headers: { 'X-Keyless-Client-Id': clientId, 'X-Keyless-Challenge-Id': challenge.challengeId, 'X-Keyless-Browser-Signature': Buffer.from(signature).toString('base64') } };
  }
  function verifyDesktop(result, proof) {
    assert.equal(result.status, 200);
    const message = JSON.stringify({ type: 'keyless-desktop-auth-proof-v1', proofId: proof.proofId, challenge: proof.challenge, computerDeviceId: proof.computerDeviceId, computerPublicKey: proof.computerPublicKey, appId: proof.appId, appName: proof.appName, origin });
    assert.ok(crypto.verify(null, Buffer.from(message), desktop.publicKey, Buffer.from(result.body.signature, 'base64')));
  }
  try {
    // Recreate the old Origin-only attack with a real, valid fixture proof.
    const originOnly = await signedRequest();
    const originRejected = await post('/sign-desktop-proof', originOnly.body);
    assert.equal(originRejected.status, 401);
    assert.match(originRejected.body.error, /Authenticated browser proof is required/);
    assert.equal(originRejected.body.signature, undefined);
    assert.equal(signatures, 0);
    console.log('PASS: Origin-only non-browser signing request rejected.');
    if (process.argv.includes('--expiry-context')) {
      for (const offset of [-1, 0, 1]) {
        const request = await signedRequest();
        clock.now = request.challenge.expiresAt + offset;
        const before = signatures;
        const result = await post('/sign-desktop-proof', request.body, request.headers);
        if (offset < 0) {
          verifyDesktop(result, request.proof);
          assert.equal(signatures, before + 1);
        } else {
          assert.ok([401, 410].includes(result.status), 'Challenge must be rejected at/after expiry; got ' + result.status);
          assert.match(result.body.error, /expired/);
          assert.equal(result.body.signature, undefined);
          assert.equal(signatures, before);
        }
        console.log('PASS: browser challenge at expiry offset ' + offset + ' ms returned HTTP ' + result.status);
      }
      const first = await signedRequest();
      const second = await signedRequest();
      const before = signatures;
      const mixed = await post('/sign-desktop-proof', first.body, { ...first.headers, 'X-Keyless-Challenge-Id': second.challenge.challengeId });
      assert.equal(mixed.status, 401);
      assert.match(mixed.body.error, /signature is invalid/);
      assert.equal(signatures, before);
      verifyDesktop(await post('/sign-desktop-proof', first.body, first.headers), first.proof);
      verifyDesktop(await post('/sign-desktop-proof', second.body, second.headers), second.proof);
      console.log('PASS: signature from another fresh challenge rejected; both original controls succeed.');
      for (const [field, replacement] of [['nonce', 'wrong-nonce'], ['method', 'GET'], ['path', '/identity'], ['origin', 'https://wrong.example'], ['clientId', 'wrong-client']]) {
        const request = await signedRequest();
        const wrongContext = { ...JSON.parse(request.message), [field]: replacement };
        const signature = await crypto.webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, browser.privateKey, Buffer.from(JSON.stringify(wrongContext)));
        const before = signatures;
        const rejected = await post('/sign-desktop-proof', request.body, { ...request.headers, 'X-Keyless-Browser-Signature': Buffer.from(signature).toString('base64') });
        assert.equal(rejected.status, 401);
        assert.match(rejected.body.error, /signature is invalid/);
        assert.equal(rejected.body.signature, undefined);
        assert.equal(signatures, before);
        verifyDesktop(await post('/sign-desktop-proof', request.body, request.headers), request.proof);
        console.log('PASS: signature over wrong ' + field + ' rejected; original context succeeds.');
      }
      const request = await signedRequest();
      const count = signatures;
      const wrongOrigin = await post('/sign-desktop-proof', request.body, { ...request.headers, Origin: 'https://wrong.example' });
      assert.equal(wrongOrigin.status, 403);
      assert.equal(signatures, count);
      assert.equal(wrongOrigin.body.signature, undefined);
      verifyDesktop(await post('/sign-desktop-proof', request.body, request.headers), request.proof);
      console.log('PASS: correct signature sent from a disallowed Origin rejected.');
      return;
    }
    if (process.argv.includes('--invalid-browser-auth')) {
      const challengeRejected = await post('/browser/challenge', JSON.stringify({ clientId: crypto.randomUUID() }));
      assert.equal(challengeRejected.status, 403);
      assert.match(challengeRejected.body.error, /not registered/);
      assert.equal(challengeRejected.body.challengeId, undefined);
      assert.equal(signatures, 0);
      console.log('PASS: wrong client ID cannot obtain a browser challenge (HTTP 403).');
      const attacker = await crypto.webcrypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
      const cases = [
        ['wrong client ID with otherwise valid signature', async request => ({ ...request.headers, 'X-Keyless-Client-Id': crypto.randomUUID() }), 403, /not registered/],
        ['random 64-byte signature', async request => ({ ...request.headers, 'X-Keyless-Browser-Signature': crypto.randomBytes(64).toString('base64') }), 401, /signature is invalid/],
        ['valid P-256 signature from an unregistered key', async request => {
          const signature = await crypto.webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, attacker.privateKey, Buffer.from(request.message));
          return { ...request.headers, 'X-Keyless-Browser-Signature': Buffer.from(signature).toString('base64') };
        }, 401, /signature is invalid/],
      ];
      for (const [label, changeHeaders, expectedStatus, expectedError] of cases) {
        const request = await signedRequest();
        const before = signatures;
        const rejected = await post('/sign-desktop-proof', request.body, await changeHeaders(request));
        assert.equal(rejected.status, expectedStatus, label);
        assert.match(rejected.body.error, expectedError, label);
        assert.equal(rejected.body.signature, undefined, label);
        assert.equal(signatures, before, `${label}: desktop signing must not run`);
        // Same challenge/body with genuine credentials succeeds, ruling out
        // expiry, replay, or an invalid proof as the reason for rejection.
        verifyDesktop(await post('/sign-desktop-proof', request.body, request.headers), request.proof);
        assert.equal(signatures, before + 1);
        console.log(`PASS: ${label} rejected HTTP ${rejected.status}; no desktop signing; genuine control accepted and verified.`);
      }
      console.log('Scope: current agent HTTP handler with isolated test keys. Live browser registration and project source unchanged.');
      return;
    }
    if (process.argv.includes('--tampering')) {
      const cases = [
        ['proofId', () => crypto.randomUUID(), 401, /Browser client signature is invalid/],
        ['challenge', () => crypto.randomBytes(32).toString('base64url'), 401, /Browser client signature is invalid/],
        ['expiresAt', value => value - 1000, 401, /Browser client signature is invalid/],
        ['computerDeviceId', () => crypto.randomUUID(), 400, /different computer/],
        ['computerPublicKey', () => 'different-public-key', 400, /different computer public key/],
        ['appId', () => 'different-app', 400, /unexpected application ID/],
        ['appName', () => 'Different App', 400, /unexpected application name/],
        ['origin', () => 'http://localhost:4999', 400, /unexpected web origin/],
      ];
      for (const [field, mutate, expectedStatus, expectedError] of cases) {
        // Fresh, still-pending challenge per case: a rejection cannot be
        // mistaken for the replay rejection of an already consumed challenge.
        const request = await signedRequest();
        const before = signatures;
        const tampered = { ...request.proof, [field]: mutate(request.proof[field]) };
        const rejected = await post('/sign-desktop-proof', JSON.stringify(tampered), request.headers);
        assert.equal(rejected.status, expectedStatus, field);
        assert.match(rejected.body.error, expectedError, field);
        assert.equal(rejected.body.signature, undefined, field);
        assert.equal(signatures, before, `${field}: rejection must precede desktop key use`);
        // Positive control: the original body with the exact same signature
        // and challenge still succeeds, proving the tampering caused failure.
        const control = await post('/sign-desktop-proof', request.body, request.headers);
        verifyDesktop(control, request.proof);
        assert.equal(signatures, before + 1);
        console.log(`PASS: changed ${field} rejected HTTP ${rejected.status}; no desktop signing; unchanged control accepted and verified.`);
      }
      console.log('Scope: current agent HTTP handler, isolated in-memory identities and non-exportable WebCrypto browser test key. No live registration or project source changes.');
      return;
    }
    const request = await signedRequest();
    const first = await post('/sign-desktop-proof', request.body, request.headers);
    verifyDesktop(first, request.proof);
    assert.equal(signatures, 1);
    const replay = await post('/sign-desktop-proof', request.body, request.headers);
    assert.equal(replay.status, 409);
    assert.match(replay.body.error, /already been consumed/);
    assert.equal(replay.body.signature, undefined);
    assert.equal(signatures, 1, 'Replay must not call desktop signing');
    console.log('PASS: first request HTTP 200, desktop signature cryptographically verified.');
    console.log(`PASS: identical replay HTTP ${replay.status}: ${replay.body.error}`);
    const race = await signedRequest();
    const before = signatures;
    const results = await Promise.all([post('/sign-desktop-proof', race.body, race.headers), post('/sign-desktop-proof', race.body, race.headers)]);
    assert.deepEqual(results.map(r => r.status).sort(), [200, 409]);
    verifyDesktop(results.find(r => r.status === 200), race.proof);
    assert.equal(signatures, before + 1);
    assert.equal(results.find(r => r.status === 409).body.signature, undefined);
    console.log('PASS: simultaneous duplicate requests returned HTTP 200 and HTTP 409; exactly one desktop signing call.');
    console.log('Scope: current agent HTTP handler, isolated in-memory identities, non-exportable WebCrypto browser test key. Live browser registration untouched.');
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
