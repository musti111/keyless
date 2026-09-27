'use strict';
const { test } = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os'), c = require('node:crypto');
const p = require('./protocol.cjs');
const { initializeFixture, openAuthority } = require('./authority.cjs');
const { serve } = require('./server.cjs');
const { createFixtureClient } = require('./client.cjs');
const { stagedStore } = require('./staged-store.cjs');
// Read-only reuse of the actual repository fixture/session. It creates temp stores.
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const { fixture } = require(path.join(repo, 'tools/enrollment/tests/recovery-replacement.cjs'));
const { verifyRecoveryCode } = require(path.join(repo, 'tools/enrollment/shared/recovery-code.cjs'));
const pem = key => key.export({ type: 'spki', format: 'pem' });
async function setup(approve) {
  const f = await fixture(approve);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-anchor-integration-'));
  const filename = path.join(directory, 'trusted-phone-keys.json');
  const original = fs.readFileSync(f.filename); fs.writeFileSync(filename, original);
  const issuer = c.generateKeyPairSync('ed25519'), key = c.generateKeyPairSync('ed25519');
  const audience = 'fixture:integration', scope = 'fixture:recovery', clientId = 'fixture-desktop';
  const db = path.join(directory, 'authority.sqlite');
  initializeFixture(db, { audience, scope, clientId, clientKey: pem(c.createPublicKey(f.options.privateKey)), issuerKey: pem(issuer.publicKey), revision: p.hash(original) });
  const authority = openAuthority(db, key.privateKey), server = await serve(authority);
  const client = createFixtureClient({ url: 'http://127.0.0.1:' + server.address().port + '/rpc', audience, clientId, privateKey: f.options.privateKey, authorityPublicKey: pem(key.publicKey) });
  const local = stagedStore(directory, scope, client);
  // Test bridge: only issue a ticket after the real session verifies proofs and
  // applies its semantic transition to a disposable verifier store. This is NOT
  // a remote production proof verifier; the issuer key never leaves this harness.
  async function approved(body = f.body, cookie = f.session.cookie, origin = f.options.authority.origin) {
    const result = await f.submit(body, cookie, origin);
    assert.equal(result.status, 'phone-recovered');
    const next = fs.readFileSync(f.filename);
    const ticket = p.seal({ type: 'keyless-anchor-transition-test-v1', audience, scope, clientId, generation: 0, revision: p.hash(original), nextRevision: p.hash(next), transactionId: f.context.transactionId, expiresAt: Date.now() + 60000 }, issuer.privateKey);
    return { next, ticket };
  }
  async function close() { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); authority.close(); }
  return { f, original, filename, directory, client, local, approved, close, scope };
}
test('actual Keyless replacement proofs precede authority transition', async () => {
  for (const field of ['phoneSignature', 'browserSignature']) {
    const x = await setup();
    try {
      await assert.rejects(x.approved({ ...x.f.body, [field]: Buffer.alloc(64).toString('base64') }));
      assert(await x.local.accepts()); assert.equal((await x.client.call('read', { scope: x.scope })).generation, 0);
      assert.deepEqual(fs.readFileSync(x.filename), x.original);
    } finally { await x.close(); }
  }
});
test('wrong recovery code and rejected local approval leave authority unchanged', async () => {
  for (const approval of [{ confirmed: true, code: 'wrong' }, { confirmed: false, code: '' }]) {
    const x = await setup(async () => ({ ...approval }));
    try { await assert.rejects(x.approved()); assert(await x.local.accepts()); }
    finally { await x.close(); }
  }
});
test('valid recovery removes old key and consumes old code; restored file denied', async () => {
  const x = await setup();
  try {
    const { next, ticket } = await x.approved(); await x.local.install(ticket, next);
    assert(await x.local.accepts());
    const state = JSON.parse(fs.readFileSync(x.filename));
    assert(!state.credentials.some(phone => phone.credentialId === 'fixture-phone'));
    assert(state.recovery.every(record => !verifyRecoveryCode(record, x.f.oldCode)));
    assert(state.recovery.some(record => verifyRecoveryCode(record, x.f.replacementCode())));
    fs.writeFileSync(x.filename, x.original);
    assert(!await x.local.accepts()); await assert.rejects(x.local.resume());
  } finally { await x.close(); }
});
for (const point of ['prepared', 'installed']) test('interruption after ' + point + ' resumes only forward', async () => {
  const x = await setup();
  try {
    const { next, ticket } = await x.approved();
    await assert.rejects(x.local.install(ticket, next, location => { if (location === point) throw Error('Simulated interruption'); }));
    assert(!await x.local.accepts());
    await stagedStore(x.directory, x.scope, x.client).resume();
    assert(await x.local.accepts()); assert.deepEqual(fs.readFileSync(x.filename), next);
    await x.local.resume(); assert.equal((await x.client.call('read', { scope: x.scope })).generation, 1);
  } finally { await x.close(); }
});
test('missing or tampered staged data cannot restore the old generation', async () => {
  const x = await setup();
  try {
    const { next, ticket } = await x.approved();
    await assert.rejects(x.local.install(ticket, next, location => { if (location === 'prepared') throw Error('Interrupted'); }));
    fs.writeFileSync(path.join(x.directory, '.anchor-next'), x.original);
    await assert.rejects(x.local.resume()); assert(!await x.local.accepts());
    fs.unlinkSync(path.join(x.directory, '.anchor-next'));
    await assert.rejects(x.local.resume()); assert(!await x.local.accepts());
  } finally { await x.close(); }
});
