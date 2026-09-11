const { repoFile } = require('./paths.cjs');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { stripTypeScriptTypes } = require('node:module');
const { DatabaseSync } = require('node:sqlite');
const nacl = require(require.resolve('tweetnacl', { paths: [repoFile('server')] }));
const origin = 'http://localhost:4000';
const phone = nacl.sign.keyPair();
const attacker = nacl.sign.keyPair();
const credentialId = 'test-enrolled-phone';
const trustedKey = Buffer.from(phone.publicKey).toString('base64');
const db = new DatabaseSync(':memory:');
db.exec(`CREATE TABLE credentials (credential_id TEXT PRIMARY KEY, public_key TEXT, device_name TEXT, created_at INTEGER);
CREATE TABLE trusted_computers (credential_id TEXT, computer_device_id TEXT, computer_name TEXT, computer_public_key TEXT, paired_at INTEGER, revoked_at INTEGER);
CREATE TABLE auth_sessions (auth_id TEXT PRIMARY KEY, challenge TEXT, credential_id TEXT, computer_device_id TEXT, app_id TEXT, app_name TEXT, origin TEXT, created_at INTEGER, expires_at INTEGER, status TEXT, approved_at INTEGER, approval_signature TEXT);`);
db.prepare('INSERT INTO credentials VALUES (?, ?, ?, ?)').run(credentialId, trustedKey, 'Fixture phone', Date.now());
db.prepare('INSERT INTO trusted_computers VALUES (?, ?, ?, ?, ?, NULL)').run(credentialId, 'fixture-pc', 'Fixture PC', 'fixture-public-key', Date.now());
function load(filename, dependencies) {
  const routes = new Map();
  const app = { use() {}, listen() {}, get: (route, fn) => routes.set('GET ' + route, fn), post: (route, fn) => routes.set('POST ' + route, fn) };
  const express = Object.assign(() => app, { json: () => () => {} });
  const source = stripTypeScriptTypes(fs.readFileSync(filename, 'utf8')).replace(/^import[\s\S]*?from\s+['"][^'"]+['"];\s*/gm, '');
  const context = vm.createContext({ Buffer, URL, Date, console: { log() {}, error() {} }, express, ...dependencies });
  vm.runInContext(source, context, { filename });
  return { routes, context };
}
async function call(route, request) {
  let status = 200, body;
  const headers = {};
  const response = {
    status(code) { status = code; return this; }, type() { return this; },
    json(value) { body = value; return this; }, send(value) { body = value; return this; },
    setHeader(name, value) { headers[name.toLowerCase()] = value; },
  };
  await route(request, response);
  return { status, body, headers };
}
const server = load(repoFile('server/src/index.ts'), { db, crypto, nacl, cors: () => () => {} });
const statusRoute = server.routes.get('GET /auth/:authId');
async function keylessFetch(url) {
  const result = await call(statusRoute, { params: { authId: decodeURIComponent(url.split('/').pop()) } });
  return { ok: result.status < 400, status: result.status, text: async () => JSON.stringify(result.body) };
}
function loadWeb(file, pins = [{ credentialId, publicKey: trustedKey }]) {
  return load(file, { randomBytes: crypto.randomBytes, createPublicKey: crypto.createPublicKey, verify: crypto.verify,
    path, process: { cwd: () => '/fixture' },
    fs: { readFileSync: () => JSON.stringify({ version: 1, credentials: pins }) },
    WEB_APP_ID: 'web-demo', WEB_APP_NAME: 'Web Demo', WEB_APP_ORIGIN: origin,
    signWebAppProof: () => { throw new Error('Unexpected app signing'); }, fetch: keylessFetch });
}
function transaction() {
  const now = Date.now();
  return { transactionId: crypto.randomUUID(), authId: crypto.randomUUID(), credentialId, challenge: crypto.randomUUID(), computerDeviceId: 'fixture-pc', computerName: 'Fixture PC', computerPublicKey: 'fixture-public-key', appId: 'web-demo', appName: 'Web Demo', origin, createdAt: now, expiresAt: now + 60000, status: 'pending', webSessionId: null };
}
function add(web, tx) {
  db.prepare('INSERT INTO auth_sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)').run(tx.authId, tx.challenge, tx.credentialId, tx.computerDeviceId, tx.appId, tx.appName, tx.origin, tx.createdAt, tx.expiresAt, 'pending');
  web.context.fixtureTransaction = tx;
  vm.runInContext('pendingWebTransactions.set(fixtureTransaction.transactionId, fixtureTransaction)', web.context);
}
async function redeem(web, tx) {
  return call(web.routes.get('POST /api/keyless/status'), { get: key => key === 'origin' ? origin : undefined, headers: {}, body: { transactionId: tx.transactionId } });
}
function signed(tx, key = phone) {
  const message = JSON.stringify({ type: 'keyless-auth-v1', authId: tx.authId, challenge: tx.challenge, computerDeviceId: tx.computerDeviceId, computerPublicKey: tx.computerPublicKey, appId: tx.appId, appName: tx.appName, origin: tx.origin });
  return Buffer.from(nacl.sign.detached(Buffer.from(message), key.secretKey)).toString('base64');
}
async function approve(tx, signature) {
  return call(server.routes.get('POST /auth/:authId/approve'), { params: { authId: tx.authId }, body: { credentialId: tx.credentialId, signature } });
}
function noCookie(result) { assert.equal(result.headers['set-cookie'], undefined); }
async function main() {
  const web = loadWeb(repoFile('web-demo/src/index.ts'));
  const tx = transaction(); add(web, tx);
  db.prepare("UPDATE auth_sessions SET status='approved', approved_at=? WHERE auth_id=?").run(Date.now(), tx.authId);
  const flag = await redeem(web, tx); assert.equal(flag.status, 401); noCookie(flag);
  console.log('PASS: database-only approved flag rejected HTTP 401, no cookie.');
  db.prepare('UPDATE auth_sessions SET approval_signature=? WHERE auth_id=?').run(signed(tx, attacker), tx.authId);
  const forged = await redeem(web, tx); assert.equal(forged.status, 401); noCookie(forged);
  console.log('PASS: forged approval signature rejected, no cookie.');
  // A compromised database can even replace the server lookup key. The RP pin must still reject it.
  const substituted = transaction(); add(web, substituted);
  db.prepare('UPDATE credentials SET public_key=? WHERE credential_id=?').run(Buffer.from(attacker.publicKey).toString('base64'), credentialId);
  assert.equal((await approve(substituted, signed(substituted, attacker))).status, 200);
  const substitution = await redeem(web, substituted); assert.equal(substitution.status, 401); noCookie(substitution);
  db.prepare('UPDATE credentials SET public_key=? WHERE credential_id=?').run(trustedKey, credentialId);
  console.log('PASS: substituted database phone key plus attacker approval rejected by independent Web Demo pin.');
  const genuine = transaction(); add(web, genuine);
  const signature = signed(genuine);
  assert.equal((await approve(genuine, signature)).status, 200);
  assert.equal(db.prepare('SELECT approval_signature FROM auth_sessions WHERE auth_id=?').get(genuine.authId).approval_signature, signature);
  const success = await redeem(web, genuine); assert.equal(success.status, 200); assert.ok(success.headers['set-cookie']);
  const replay = await redeem(web, genuine); assert.equal(replay.status, 409); noCookie(replay);
  console.log('PASS: genuine phone approval persisted, independently verified, and minted one session; repeat redemption rejected.');
  const copied = transaction(); add(web, copied);
  db.prepare("UPDATE auth_sessions SET status='approved', approval_signature=? WHERE auth_id=?").run(signature, copied.authId);
  const cross = await redeem(web, copied); assert.equal(cross.status, 401); noCookie(cross);
  console.log('PASS: copying a genuine approval into another transaction rejected.');
  const expired = transaction(); expired.expiresAt = Date.now() - 1000; add(web, expired);
  db.prepare("UPDATE auth_sessions SET status='approved', approval_signature=? WHERE auth_id=?").run(signed(expired), expired.authId);
  const expiry = await redeem(web, expired); assert.equal(expiry.status, 401); noCookie(expiry);
  console.log('PASS: expired signed approval rejected.');
  const changed = transaction(); add(web, changed);
  db.prepare("UPDATE auth_sessions SET status='approved', challenge=?, approval_signature=? WHERE auth_id=?").run('changed-context', signed(changed), changed.authId);
  const context = await redeem(web, changed); assert.ok(context.status >= 400); noCookie(context);
  console.log('PASS: changed database challenge rejected.');
  assert.throws(() => loadWeb(repoFile('web-demo/src/index.ts'), []), /provisioned/);
  console.log('PASS: empty trust configuration refuses startup.');
  console.log('Scope: actual server and Web Demo route handlers, isolated SQLite database and fixture keys; live database untouched.');
}
main().catch(error => { console.error(error.stack); process.exitCode = 1; }).finally(() => db.close());
