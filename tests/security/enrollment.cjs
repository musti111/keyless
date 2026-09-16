const { repoFile } = require('./paths.cjs');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { stripTypeScriptTypes } = require('node:module');
const nacl = require(require.resolve('tweetnacl', { paths: [repoFile('server')] }));

const {DatabaseSync}=require('node:sqlite');
const sqlite=new DatabaseSync(':memory:');
sqlite.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE credentials(credential_id TEXT PRIMARY KEY,public_key TEXT NOT NULL,device_name TEXT NOT NULL,created_at INTEGER NOT NULL);
CREATE TABLE pairing_sessions(pairing_id TEXT PRIMARY KEY,challenge TEXT,computer_device_id TEXT,computer_name TEXT,computer_public_key TEXT,created_at INTEGER,expires_at INTEGER,status TEXT,credential_id TEXT REFERENCES credentials(credential_id));
CREATE TABLE trusted_computers(credential_id TEXT REFERENCES credentials(credential_id),computer_device_id TEXT,computer_name TEXT,computer_public_key TEXT,paired_at INTEGER,revoked_at INTEGER,PRIMARY KEY(credential_id,computer_device_id));`);
const db={prepare:sql=>sqlite.prepare(sql),transaction:fn=>()=>{sqlite.exec('BEGIN');try{const result=fn();sqlite.exec('COMMIT');return result;}catch(error){sqlite.exec('ROLLBACK');throw error;}}};
db.credentials={get:id=>sqlite.prepare('SELECT * FROM credentials WHERE credential_id=?').get(id),has:id=>!!sqlite.prepare('SELECT 1 FROM credentials WHERE credential_id=?').get(id),set:(id,c)=>sqlite.prepare('INSERT INTO credentials VALUES(?,?,?,?)').run(id,c.public_key,c.device_name,c.created_at)};
db.pairingSessions={get:id=>sqlite.prepare('SELECT * FROM pairing_sessions WHERE pairing_id=?').get(id),set:(id,p)=>sqlite.prepare('INSERT INTO pairing_sessions VALUES(?,?,?,?,?,?,?,?,?)').run(id,p.challenge,p.computer_device_id,p.computer_name,p.computer_public_key,p.created_at,p.expires_at,p.status,p.credential_id)};

function load() {
  const routes = new Map();
  const app = { use() {}, listen() {}, get: (route, fn) => routes.set('GET ' + route, fn), post: (route, fn) => routes.set('POST ' + route, fn) };
  const express = Object.assign(() => app, { json: () => () => {} });
  const source = stripTypeScriptTypes(fs.readFileSync(repoFile('server/src/index.ts'), 'utf8')).replace(/^import[\s\S]*?from\s+['"][^'"]+['"];\s*/gm, '');
  const context = vm.createContext({ Buffer, URL, Date, console: { log() {}, error() {} }, express, crypto, nacl, cors: () => () => {}, db });
  vm.runInContext(source, context);
  return routes;
}

async function call(route, body, pairingId) {
  let status = 200;
  let responseBody;
  const response = { status(code) { status = code; return this; }, json(value) { responseBody = value; return this; } };
  await route({ params: { pairingId }, body }, response);
  return { status, body: responseBody };
}

function pairing(pairingId, expiresAt = Date.now() + 60000) {
  return { pairing_id: pairingId, challenge: 'challenge-' + pairingId, computer_device_id: 'pc-' + pairingId, computer_name: 'Test PC', computer_public_key: 'pc-key-' + pairingId, created_at: Date.now(), expires_at: expiresAt, status: 'pending', credential_id: null };
}

function signature(session, key) {
  const message = JSON.stringify({ type: 'keyless-pairing-v1', pairingId: session.pairing_id, challenge: session.challenge, computerDeviceId: session.computer_device_id, computerPublicKey: session.computer_public_key });
  return Buffer.from(nacl.sign.detached(Buffer.from(message), key.secretKey)).toString('base64');
}

async function main() {
  const routes = load();
  assert.equal(routes.has('POST /credentials/register'),false,'Unsigned credential registration must stay removed');
  const approve = routes.get('POST /pairing/:pairingId/approve');
  const phone = nacl.sign.keyPair();
  const attacker = nacl.sign.keyPair();
  const publicKey = Buffer.from(phone.publicKey).toString('base64');
  const attackerPublicKey = Buffer.from(attacker.publicKey).toString('base64');

  const fresh = pairing('fresh');
  db.pairingSessions.set('fresh', fresh);
  const valid = await call(approve, { credentialId: 'new-phone', publicKey, deviceName: 'Disposable phone', signature: signature(fresh, phone) }, 'fresh');
  assert.equal(valid.status, 200);
  assert.equal(db.credentials.get('new-phone').public_key, publicKey);
  assert.equal((await call(approve, { credentialId: 'new-phone', publicKey, deviceName: 'Disposable phone', signature: signature(fresh, phone) }, 'fresh')).status, 409);

  const forged = pairing('forged');
  db.pairingSessions.set('forged', forged);
  db.credentials.set('known-phone', { credential_id: 'known-phone', public_key: publicKey, device_name: 'Known phone', created_at: Date.now() });
  const substituted = await call(approve, { credentialId: 'known-phone', publicKey: attackerPublicKey, deviceName: 'Forged phone', signature: signature(forged, attacker) }, 'forged');
  assert.equal(substituted.status, 409);
  assert.equal(db.pairingSessions.get('forged').status, 'pending');

  const expired = pairing('expired', Date.now() - 1);
  db.pairingSessions.set('expired', expired);
  assert.equal((await call(approve, { credentialId: 'expired-phone', publicKey, deviceName: 'Expired phone', signature: signature(expired, phone) }, 'expired')).status, 410);
  assert.equal(db.credentials.has('expired-phone'), false);

  const invalid = pairing('invalid');
  db.pairingSessions.set('invalid', invalid);
  assert.equal((await call(approve, { credentialId: 'invalid-phone', publicKey, deviceName: 'Invalid phone', signature: signature(invalid, attacker) }, 'invalid')).status, 401);
  assert.equal(db.credentials.has('invalid-phone'), false);
  assert.equal(sqlite.prepare('SELECT COUNT(*) AS count FROM trusted_computers WHERE credential_id=?').get('new-phone').count,1);
  const rollback=pairing('rollback');db.pairingSessions.set('rollback',rollback);
  sqlite.exec("CREATE TRIGGER fail_fixture BEFORE INSERT ON trusted_computers WHEN NEW.computer_device_id='pc-rollback' BEGIN SELECT RAISE(ABORT,'fixture storage failure'); END");
  const failed=await call(approve,{credentialId:'rollback-phone',publicKey,deviceName:'Rollback fixture',signature:signature(rollback,phone)},'rollback');
  assert.equal(failed.status,500);assert.equal(db.credentials.has('rollback-phone'),false);assert.equal(db.pairingSessions.get('rollback').status,'pending');
  sqlite.exec('DROP TRIGGER fail_fixture');
  assert.equal((await call(approve,{credentialId:'rollback-phone',publicKey,deviceName:'Rollback fixture',signature:signature(rollback,phone)},'rollback')).status,200);
  const missing=pairing('missing');db.pairingSessions.set('missing',missing);assert.equal((await call(approve,{credentialId:'missing-phone',deviceName:'Missing key',signature:signature(missing,phone)},'missing')).status,400);assert(!db.credentials.has('missing-phone'));
  console.log('PASS: real SQLite rollback leaves no credential or approved pairing after trust insertion fails; retry succeeds; unsigned registration is absent.');
  sqlite.close();
  console.log('PASS: disposable enrollment verifies the supplied key, rejects substitution, rejects expiry, and consumes pairing approval once.');
}

main().catch(error => { console.error(error.stack); process.exitCode = 1; });