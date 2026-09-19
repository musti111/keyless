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
const browser = crypto.generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
const otherBrowser = crypto.generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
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
  return { browserBinding: { publicKey: browser.publicKey, cookie: crypto.randomUUID(), expiresAt: now + 60000 }, browserNonce: crypto.randomUUID(), transactionId: crypto.randomUUID(), authId: crypto.randomUUID(), credentialId, challenge: crypto.randomUUID(), computerDeviceId: 'fixture-pc', computerName: 'Fixture PC', computerPublicKey: 'fixture-public-key', appId: 'web-demo', appName: 'Web Demo', origin, createdAt: now, expiresAt: now + 60000, status: 'pending', webSessionId: null };
}
function add(web, tx) {
  db.prepare('INSERT INTO auth_sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)').run(tx.authId, tx.challenge, tx.credentialId, tx.computerDeviceId, tx.appId, tx.appName, tx.origin, tx.createdAt, tx.expiresAt, 'pending');
  web.context.fixtureTransaction = tx;
  vm.runInContext('pendingWebTransactions.set(fixtureTransaction.transactionId, fixtureTransaction)', web.context);
}
function redemptionRequest(tx, signingKey = browser.privateKey) {
  const message = JSON.stringify({type: 'keyless-web-redemption-v1', transactionId: tx.transactionId,
    nonce: tx.browserNonce, origin, method: 'POST', path: '/api/keyless/status'});
  return {get: key => key === 'origin' ? origin : undefined,
    headers: {cookie: 'keyless_signin_browser=' + tx.browserBinding.cookie},
    body: {transactionId: tx.transactionId, browserSignature: crypto.sign('sha256', Buffer.from(message),
      {key: signingKey, dsaEncoding: 'ieee-p1363'}).toString('base64')}};
}
async function redeem(web, tx) {
  return call(web.routes.get('POST /api/keyless/status'), redemptionRequest(tx));
}
function signed(tx, key = phone) {
  const message = JSON.stringify({ type: 'keyless-auth-v1', authId: tx.authId, challenge: tx.challenge, computerDeviceId: tx.computerDeviceId, computerPublicKey: tx.computerPublicKey, appId: tx.appId, appName: tx.appName, origin: tx.origin });
  return Buffer.from(nacl.sign.detached(Buffer.from(message), key.secretKey)).toString('base64');
}
async function approve(tx, signature) {
  return call(server.routes.get('POST /auth/:authId/approve'), { params: { authId: tx.authId }, body: { credentialId: tx.credentialId, signature } });
}
function noCookie(result) { assert.equal(result.headers['set-cookie'], undefined); }
async function browserRedemptionTests() {
  const web = loadWeb(repoFile('web-demo/src/index.ts'));
  const html=await call(web.routes.get('GET /'), {});
  const script=html.body.match(/<script>([\s\S]*?)<\/script>/)[1];
  new vm.Script(script);
  const elements = new Map();
  const handlers = {};
  const element = id => {
    if (!elements.has(id)) elements.set(id, { hidden: id === 'finishButton', disabled: false, textContent: '',
      addEventListener: (event, fn) => { handlers[id + ':' + event] = fn; } });
    return elements.get(id);
  };
  let sessionResult = { authenticated: true, appName: 'Web Demo' }, delayedResolve;
  let delay = false, failLogout = false;
  const ui = vm.createContext({ document: { getElementById: element, addEventListener() {} },
    console: { log() {}, error() {} }, setInterval() {}, setTimeout, TextEncoder, Uint8Array,
    fetch: async url => {
      if (url === '/api/logout') return { ok: !failLogout };
      if (delay) return new Promise(resolve => { delayedResolve = resolve; });
      return { ok: true, json: async () => sessionResult };
    } });
  vm.runInContext(script, ui);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(element('title').textContent, 'Signed in');
  assert.equal(element('finishButton').hidden, false);
  failLogout = true; await handlers['finishButton:click']();
  assert.equal(element('finishButton').hidden, false);
  assert.match(element('status').textContent, /Sign-out did not finish/);
  failLogout = false; delay = true;
  const checking = vm.runInContext('refreshSession()', ui);
  await handlers['finishButton:click']();
  delayedResolve({ ok: true, json: async () => sessionResult }); await checking;
  assert.equal(element('finishButton').hidden, true);
  assert.equal(element('keylessButton').hidden, false);
  delay = false;
  vm.runInContext("showSession({ appName: 'Web Demo' })", ui);
  sessionResult = { authenticated: false };
  await vm.runInContext('refreshSession()', ui);
  assert.match(element('status').textContent, /session ended/);
  console.log('PASS: actual page restores session, reports failed logout, ignores stale session response after logout and displays expiry.');
  const setup=transaction(), proofId=crypto.randomUUID();
  const upstream={...setup, proofId, appProofId:crypto.randomUUID()};
  let upstreamCalls=0;
  web.context.signWebAppProof=()=>({signature:'fixture-app-signature'});
  web.context.fetch=async()=>{upstreamCalls++;return {ok:true,status:200,text:async()=>JSON.stringify(upstream)}};
  const startRoute=web.routes.get('POST /api/keyless/start');
  const startBody={computerDeviceId:setup.computerDeviceId,computerPublicKey:setup.computerPublicKey};
  const startRequest={get:()=>origin,headers:{},body:startBody};
  assert.equal((await call(startRoute,startRequest)).status,400);
  assert.equal(upstreamCalls,0);
  const started=await call(startRoute,{...startRequest,body:{...startBody,browserPublicKey:browser.publicKey.export({format:'jwk'})}});
  assert.equal(started.status,200); assert.match(started.headers['set-cookie'],/HttpOnly; SameSite=Strict/);
  const cookie=started.headers['set-cookie'].split(';')[0];
  const submit=web.routes.get('POST /api/keyless/desktop-proof');
  const continuation={get:()=>origin,headers:{},body:{proofId,signature:'fixture-desktop-signature'}};
  const callsBefore=upstreamCalls;
  assert.equal((await call(submit,continuation)).status,401); assert.equal(upstreamCalls,callsBefore);
  const continued=await call(submit,{...continuation,headers:{cookie}});
  assert.equal(continued.status,200); assert.ok(continued.body.browserNonce);
  const bound=vm.runInContext('pendingWebTransactions',web.context).get(continued.body.transactionId);
  assert.equal(bound.browserBinding.cookie,cookie.split('=')[1]);
  assert.equal(bound.browserBinding.publicKey.export({format:'pem',type:'spki'}),browser.publicKey.export({format:'pem',type:'spki'}));
  assert.equal((await call(submit,{...continuation,headers:{cookie}})).status,401);
  web.context.fetch=keylessFetch;
  console.log('PASS: start binds public browser key and HttpOnly cookie; missing cookie cannot continue; binding is single-use; rendered browser script parses.');
  const tx = transaction(); add(web, tx);
  assert.equal((await approve(tx, signed(tx))).status, 200);
  const route = web.routes.get('POST /api/keyless/status');
  const copied = {get: () => origin, headers: {}, body: {transactionId: tx.transactionId}};
  const attacks = [copied, {...copied, headers: redemptionRequest(tx).headers},
    redemptionRequest(tx, otherBrowser.privateKey),
    {...redemptionRequest(tx), headers: {cookie: 'keyless_signin_browser=wrong'}}];
  for(const request of attacks) { const r=await call(route,request); assert.equal(r.status,401); noCookie(r); }
  assert.equal(tx.status,'pending');
  console.log('PASS: copied transaction ID, missing signature, wrong signing key, and wrong cookie cannot mint a session.');
  const request=redemptionRequest(tx);
  const race=await Promise.all([call(route,request),call(route,request)]);
  assert.deepEqual(race.map(r=>r.status).sort(),[200,401]);
  assert.equal(race.filter(r=>r.headers['set-cookie']).length,1);
  const replay=await call(route,request); assert.equal(replay.status,409); noCookie(replay);
  console.log('PASS: simultaneous identical signed requests issue exactly one cookie; later replay fails.');
  const pending=transaction(); add(web,pending);
  const old=redemptionRequest(pending), oldNonce=pending.browserNonce;
  const poll=await call(route,old); assert.equal(poll.body.status,'pending'); noCookie(poll);
  assert.notEqual(poll.body.browserNonce,oldNonce);
  assert.equal((await call(route,old)).status,401);
  assert.equal((await approve(pending,signed(pending))).status,200);
  assert.equal((await redeem(web,pending)).status,200);
  console.log('PASS: pending poll rotates nonce; old proof fails and fresh proof completes approved sign-in.');
  const crossed=transaction(); add(web,crossed);
  const badContext=redemptionRequest(tx); badContext.body.transactionId=crossed.transactionId;
  badContext.headers=redemptionRequest(crossed).headers;
  assert.equal((await call(route,badContext)).status,401);
  console.log('PASS: signature from another transaction is rejected.');
  console.log('Scope: current route handlers with fixture keys and cookies; no live state changed.');
}
async function main() {
  if(process.argv.includes('--browser-redemption')) return browserRedemptionTests();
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
  const sessionRoute = web.routes.get('GET /api/session');
  const cookie = success.headers['set-cookie'].split(';')[0];
  const sessionRequest = { headers: { cookie } };
  assert.equal((await call(sessionRoute, sessionRequest)).body.authenticated, true);
  const phonesRoute = web.routes.get('GET /api/phones');
  assert.equal((await call(phonesRoute,{headers:{},get:()=>undefined})).status,401);
  assert.equal((await call(phonesRoute,{...sessionRequest,get:()=> 'http://evil.test'})).status,403);
  web.context.fs.readFileSync = () => JSON.stringify({version:1,credentials:[{credentialId,publicKey:trustedKey}],recovery:[{credentialId,publicKey:trustedKey,appId:'web-demo',origin,hash:'PRIVATE-VERIFIER',salt:'PRIVATE-SALT'}]});
  const phoneList=await call(phonesRoute,{...sessionRequest,get:()=>undefined});
  assert.equal(phoneList.status,200);assert.equal(phoneList.body.phones[0].current,true);assert.equal(phoneList.body.phones[0].recoveryEnabled,true);
  assert(!JSON.stringify(phoneList.body).includes(trustedKey));assert(!JSON.stringify(phoneList.body).includes('PRIVATE'));
  assert.equal(phoneList.headers['cache-control'],'no-store');
  // Simulate a legitimate local trust update without restarting the running RP.
  web.context.fs.readFileSync = () => JSON.stringify({ version: 1, credentials: [
    { credentialId: 'other-phone', publicKey: Buffer.from(attacker.publicKey).toString('base64') },
  ] });
  assert.equal((await call(sessionRoute, sessionRequest)).body.authenticated, false);
  web.context.fs.readFileSync = () => JSON.stringify({ version: 1, credentials: [{ credentialId, publicKey: trustedKey }] });
  assert.equal((await call(sessionRoute, sessionRequest)).body.authenticated, false);
  assert.equal((await call(phonesRoute,{...sessionRequest,get:()=>undefined})).status,401);
  console.log('PASS: phone manager requires a live session, rejects foreign origins and withholds public keys and recovery verifiers.');
  console.log('PASS: removing a phone invalidates its session without restart; restoring its pin cannot revive that session.');
  for (const mode of ['changed-key', 'missing-file', 'corrupt-file', 'revoked']) {
    const current = transaction(); add(web, current);
    assert.equal((await approve(current, signed(current))).status, 200);
    const result = await redeem(web, current); assert.equal(result.status, 200);
    const currentCookie = result.headers['set-cookie'].split(';')[0];
    web.context.fs.readFileSync = () => {
      if (mode === 'revoked') return JSON.stringify({version:1,credentials:[{credentialId,publicKey:trustedKey}],revoked:[{credentialId,publicKey:trustedKey}]});
      if (mode === 'missing-file') throw Error('ENOENT');
      if (mode === 'corrupt-file') return 'broken';
      return JSON.stringify({ version: 1, credentials: [{ credentialId, publicKey: Buffer.from(attacker.publicKey).toString('base64') }] });
    };
    const statusRequest = { get: () => origin, headers: { cookie: currentCookie + '; keyless_signin_browser=' + current.browserBinding.cookie }, body: { transactionId: current.transactionId } };
    assert.equal((await call(web.routes.get('POST /api/keyless/status'), statusRequest)).status, 409);
    assert.equal((await call(sessionRoute, { headers: { cookie: currentCookie } })).body.authenticated, false);
    web.context.fs.readFileSync = () => JSON.stringify({ version: 1, credentials: [{ credentialId, publicKey: trustedKey }] });
  }
  const revokedPending = transaction(); add(web, revokedPending);
  assert.equal((await approve(revokedPending, signed(revokedPending))).status, 200);
  web.context.fs.readFileSync = () => JSON.stringify({ version: 1, credentials: [{ credentialId, publicKey: trustedKey }], revoked: [{credentialId,publicKey:trustedKey}] });
  assert.equal((await redeem(web, revokedPending)).status, 401);
  web.context.fs.readFileSync = () => JSON.stringify({ version: 1, credentials: [{ credentialId, publicKey: trustedKey }] });
  console.log('PASS: changed keys, missing/corrupt trust invalidate sessions and idempotent status; removed phone cannot redeem a pending approval.');
  const logoutTransaction = transaction(); add(web, logoutTransaction);
  assert.equal((await approve(logoutTransaction, signed(logoutTransaction))).status, 200);
  const login = await redeem(web, logoutTransaction);
  const logoutCookie = login.headers['set-cookie'].split(';')[0];
  const logout = web.routes.get('POST /api/logout');
  const logoutRequest = { get: () => origin, headers: { cookie: logoutCookie } };
  assert.equal((await call(logout, { ...logoutRequest, get: () => 'http://evil.test' })).status, 403);
  assert.equal((await call(sessionRoute, logoutRequest)).body.authenticated, true);
  assert.equal((await call(logout, logoutRequest)).body.authenticated, false);
  assert.equal((await call(sessionRoute, logoutRequest)).body.authenticated, false);
  assert.equal((await call(logout, logoutRequest)).status, 200);
  console.log('PASS: same-origin logout destroys the server session; cross-origin logout refused; repeated logout safe.');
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
