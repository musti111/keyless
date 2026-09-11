const { repoFile } = require('./paths.cjs');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const http = require('node:http');
const assert = require('node:assert/strict');
const { stripTypeScriptTypes } = require('node:module');
async function fixture(run) {
  const text = fs.readFileSync(repoFile('desktop/src/web-agent.ts'), 'utf8');
  const source = stripTypeScriptTypes(text.slice(0, text.indexOf('const server ='))).replace(/^import[\s\S]*?from\s+['"][^'"]+['"];\s*/gm, '');
  const files = new Map();
  const context = vm.createContext({ Buffer, path, process: { cwd: () => '/isolated' },
    ...crypto, randomInt: () => 12345678,
    fs: { existsSync: name => files.has(path.basename(name)), readFileSync: name => files.get(path.basename(name)), mkdirSync() {}, writeFileSync: (name, data) => files.set(path.basename(name), data) },
    getDesktopIdentity: () => ({ deviceId: 'test-pc', deviceName: 'Fixture', publicKey: 'public-fixture' }),
    console: { log() {}, error() {} },
  });
  vm.runInContext(source, context);
  // Mirrors startup initialization; no live code or real key is read.
  vm.runInContext('ensureBrowserBootstrap()', context);
  const handler = vm.runInContext('handleRequest', context);
  const server = http.createServer((req, res) => { void handler(req, res); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  async function request(route, body) {
    const response = await fetch(base + route, { method: body ? 'POST' : 'GET', headers: { Origin: 'http://localhost:4000', 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(5000) });
    return { status: response.status, body: await response.json() };
  }
  const keys = await crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const exported = await crypto.webcrypto.subtle.exportKey('jwk', keys.publicKey);
  const publicKeyJwk = { kty: exported.kty, crv: exported.crv, x: exported.x, y: exported.y };
  async function registration(code = '12345678', validSignature = true) {
    const body = { clientId: crypto.randomUUID(), publicKeyJwk, bootstrapCode: code, registrationNonce: crypto.randomUUID() };
    const message = JSON.stringify({ type: 'keyless-browser-agent-register-v1', clientId: body.clientId, origin: 'http://localhost:4000', publicKeyJwk, bootstrapCode: code, registrationNonce: body.registrationNonce });
    body.signature = validSignature ? Buffer.from(await crypto.webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, Buffer.from(message))).toString('base64') : Buffer.alloc(64).toString('base64');
    return body;
  }
  try { await run({ request, registration, files, context }); }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}
async function main() {
  await fixture(async ({ request, registration, files }) => {
    for (let i = 0; i < 5; i++) assert.equal((await request('/browser/register', await registration('00000000'))).status, 401);
    await request('/browser/status');
    const locked = await request('/browser/register', await registration());
    assert.equal(locked.status, 429); assert.match(locked.body.error, /Restart/); assert.equal(files.size, 0);
    console.log('PASS: five bad guesses exhaust shared budget; status reads do not reset it; correct sixth attempt is locked.');
  });
  await fixture(async ({ request, registration }) => {
    const bodies = await Promise.all(Array.from({ length: 12 }, () => registration('00000000')));
    const results = await Promise.all(bodies.map(body => request('/browser/register', body)));
    assert.equal(results.filter(result => result.status === 401).length, 5);
    assert.equal(results.filter(result => result.status === 429).length, 7);
    console.log('PASS: twelve concurrent guesses from distinct client IDs allow only five attempts.');
  });
  await fixture(async ({ request, registration, files }) => {
    for (let i = 0; i < 4; i++) assert.equal((await request('/browser/register', await registration('00000000'))).status, 401);
    assert.equal((await request('/browser/register', await registration())).status, 200);
    assert.equal((await request('/browser/status')).body.registered, true);
    assert.ok(files.has('web-browser-client.json'));
    assert.equal((await request('/browser/register', await registration())).status, 409);
    console.log('PASS: valid fifth attempt registers, persists public key, and prevents replacement of registered browser.');
  });
  await fixture(async ({ request, registration }) => {
    for (let i = 0; i < 5; i++) assert.equal((await request('/browser/register', await registration('12345678', false))).status, 401);
    assert.equal((await request('/browser/register', await registration())).status, 429);
    console.log('PASS: invalid signatures also consume attempts even when code is correct.');
  });
  await fixture(async ({ request, registration, context }) => {
    vm.runInContext('browserBootstrap.expiresAt = Date.now() - 1', context);
    assert.equal((await request('/browser/register', await registration())).status, 410);
    console.log('PASS: expired code remains rejected.');
  });
  await fixture(async ({ request, registration }) => {
    assert.equal((await request('/browser/register', await registration())).status, 200);
    console.log('PASS: fresh agent state permits valid registration.');
  });
}
main().catch(error => { console.error(error.stack); process.exitCode = 1; });
