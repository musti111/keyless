'use strict';
const { test } = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), c = require('node:crypto');
const p = require('./protocol.cjs'), possession = require('./recovery-possession.cjs');
const { binding } = require('./recovery-verifier.cjs');
const { initializeFixture, openAuthority } = require('./authority.cjs');
const { serve } = require('./server.cjs');
const { createFixtureClient } = require('./client.cjs');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const { fixture } = require(path.join(repo, 'tools/enrollment/tests/recovery-replacement.cjs'));
const pem = key => key.export({ type: 'spki', format: 'pem' });
async function setup() {
  const f = await fixture();
  const document = fs.readFileSync(f.filename, 'utf8');
  const scope = 'fixture:remote-recovery', audience = 'fixture:remote-authority', clientId = 'fixture-client';
  const policy = { document, recoveryId: f.context.recoveryId, desktopPublicKey: f.options.authority.publicKey,
    browserPublicKeyJwk: f.options.registeredBrowser.publicKeyJwk, recoveryPublicKey: possession.publicKey(f.oldCode, scope) };
  // This supplies real existing-protocol fixture signatures and successor code.
  // The remote verifier never calls this local session or trusts its result.
  await f.submit();
  const next = fs.readFileSync(f.filename);
  const bundle = { audience, scope, generation: 0, context: f.context,
    nextRecoveryPublicKey: possession.publicKey(f.replacementCode(), scope),
    desktopSignature: f.session.publicContext.desktopSignature, phoneSignature: f.body.phoneSignature, browserSignature: f.body.browserSignature };
  const bytes = binding(bundle);
  bundle.recoverySignature = possession.sign(f.oldCode, scope, bytes);
  bundle.nextRecoverySignature = possession.sign(f.replacementCode(), scope, bytes);
  bundle.phoneBindingSignature = c.sign(null, bytes, f.replacementPhone.privateKey).toString('base64');
  bundle.browserBindingSignature = c.sign('sha256', bytes, { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-remote-proof-fixture-'));
  const filename = path.join(directory, 'authority.sqlite');
  const authorityKey = c.generateKeyPairSync('ed25519'), issuer = c.generateKeyPairSync('ed25519');
  initializeFixture(filename, { audience, scope, clientId, clientKey: f.options.authority.publicKey, issuerKey: pem(issuer.publicKey), revision: p.hash(document), recoveryPolicy: policy });
  let authority, server, client;
  async function start() {
    authority = openAuthority(filename, authorityKey.privateKey); server = await serve(authority);
    client = createFixtureClient({ url: 'http://127.0.0.1:' + server.address().port + '/rpc', audience, clientId, privateKey: f.options.privateKey, authorityPublicKey: pem(authorityKey.publicKey) });
  }
  await start();
  return { f, scope, audience, clientId, bundle, document, next, issuer,
    get client() { return client; },
    async restart() { await this.close(); await start(); },
    async close() { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); authority.close(); } };
}
test('remote service requires every signature, not a desktop assertion', async () => {
  const x = await setup();
  try {
    for (const field of ['desktopSignature','phoneSignature','browserSignature','recoverySignature','nextRecoverySignature','phoneBindingSignature','browserBindingSignature']) {
      await assert.rejects(x.client.call('prepare-recovery', { scope: x.scope, bundle: { ...x.bundle, [field]: Buffer.alloc(64).toString('base64') } }));
      assert(await x.client.accepts(x.scope, x.document));
    }
  } finally { await x.close(); }
});
test('wrong recovery code cannot generate a matching possession proof', async () => {
  const x = await setup();
  try {
    const wrongCode = 'KEYLESS-R1-' + c.randomBytes(24).toString('hex').toUpperCase().match(/.{8}/g).join('-');
    await assert.rejects(x.client.call('prepare-recovery', { scope: x.scope, bundle: { ...x.bundle, recoverySignature: possession.sign(wrongCode, x.scope, binding(x.bundle)) } }));
    assert(await x.client.accepts(x.scope, x.document));
    assert.throws(() => possession.publicKey('123456', x.scope));
    assert.throws(() => possession.publicKey(x.f.oldCode, 'live-account'));
  } finally { await x.close(); }
});
test('scope, generation, successor key and context tampering fail', async () => {
  const x = await setup();
  try {
    for (const change of [{ scope: 'fixture:other' }, { audience: 'fixture:other' }, { generation: 1 },
      { nextRecoveryPublicKey: x.f.options.authority.publicKey },
      { context: { ...x.bundle.context, oldCredentialId: 'other' } },
      { context: { ...x.bundle.context, expiresAt: Date.now() - 1 } },
      { context: { ...x.bundle.context, trustRevision: '0'.repeat(64) } },
      { context: { ...x.bundle.context, candidate: { ...x.bundle.context.candidate, credentialId: 'other' } } }]) {
      await assert.rejects(x.client.call('prepare-recovery', { scope: x.scope, bundle: { ...x.bundle, ...change } }));
    }
    assert(await x.client.accepts(x.scope, x.document));
  } finally { await x.close(); }
});
test('issuer ticket bypass is disabled even with a valid fixture issuer signature', async () => {
  const x = await setup();
  try {
    const ticket = p.seal({ type: 'keyless-anchor-transition-test-v1', audience: x.audience, scope: x.scope, clientId: x.clientId,
      generation: 0, revision: p.hash(x.document), nextRevision: p.hash('arbitrary'), transactionId: 'bypass', expiresAt: Date.now() + 60000 }, x.issuer.privateKey);
    await assert.rejects(x.client.call('prepare', { scope: x.scope, ticket }));
    await assert.rejects(x.client.call('prepare-recovery', { scope: x.scope, bundle: x.bundle, nextDocument: x.document }));
    assert(await x.client.accepts(x.scope, x.document));
  } finally { await x.close(); }
});
test('remote derivation matches actual replacement; pending and rotation survive restart', async () => {
  const x = await setup();
  try {
    const pending = await x.client.call('prepare-recovery', { scope: x.scope, bundle: x.bundle });
    assert.equal(pending.nextRevision, p.hash(x.next)); assert(!('nextPolicy' in pending));
    assert(!JSON.stringify(pending).includes(x.f.oldCode)); assert(!JSON.stringify(pending).includes(x.f.replacementCode()));
    assert(!JSON.stringify(x.bundle).includes(x.f.oldCode)); assert(!JSON.stringify(x.bundle).includes(x.f.replacementCode()));
    await x.restart();
    assert(!await x.client.accepts(x.scope, x.document)); assert(!await x.client.accepts(x.scope, x.next));
    const retry = await x.client.call('prepare-recovery', { scope: x.scope, bundle: x.bundle });
    assert.equal(retry.nextRevision, pending.nextRevision);
    await x.client.call('finish', { scope: x.scope, transactionId: x.bundle.context.transactionId, installedRevision: p.hash(x.next) });
    await x.restart();
    assert(await x.client.accepts(x.scope, x.next)); assert(!await x.client.accepts(x.scope, x.document));
    await assert.rejects(x.client.call('prepare-recovery', { scope: x.scope, bundle: x.bundle }));
    const { createRecoveryReplacementSession, signedBytes } = require(path.join(repo, 'tools/enrollment/shared/recovery-replacement-session.cjs'));
    const phone = c.generateKeyPairSync('ed25519'); let newestCode;
    const nextSession = createRecoveryReplacementSession({ ...x.f.options,
      recoveryId: x.f.store.snapshot().recovery[0].id,
      candidate: { credentialId: 'third-fixture-phone', publicKey: Buffer.from(phone.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') },
      approveLocally: async data => { newestCode = data.replacementCode; return { confirmed: true, code: x.f.replacementCode() }; } });
    const context = nextSession.publicContext.context;
    const proof = { clientId: x.f.options.registeredBrowser.clientId,
      phoneSignature: c.sign(null, signedBytes('phone', context), phone.privateKey).toString('base64'),
      browserSignature: c.sign('sha256', signedBytes('browser', context), { key: x.f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64') };
    await nextSession.submit(proof, nextSession.cookie, context.origin);
    const second = { audience: x.audience, scope: x.scope, generation: 1, context,
      nextRecoveryPublicKey: possession.publicKey(newestCode, x.scope), desktopSignature: nextSession.publicContext.desktopSignature,
      phoneSignature: proof.phoneSignature, browserSignature: proof.browserSignature };
    const bound = binding(second);
    second.nextRecoverySignature = possession.sign(newestCode, x.scope, bound);
    second.phoneBindingSignature = c.sign(null, bound, phone.privateKey).toString('base64');
    second.browserBindingSignature = c.sign('sha256', bound, { key: x.f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
    second.recoverySignature = possession.sign(x.f.oldCode, x.scope, bound);
    await assert.rejects(x.client.call('prepare-recovery', { scope: x.scope, bundle: second }));
    assert(await x.client.accepts(x.scope, x.next));
    second.recoverySignature = possession.sign(x.f.replacementCode(), x.scope, bound);
    assert.equal((await x.client.call('prepare-recovery', { scope: x.scope, bundle: second })).phase, 'pending');
  } finally { await x.close(); }
});
