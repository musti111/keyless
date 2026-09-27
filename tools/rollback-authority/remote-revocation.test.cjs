'use strict';
const { test } = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), c = require('node:crypto');
const p = require('./protocol.cjs'), possession = require('./recovery-possession.cjs');
const revocation = require('./revocation-verifier.cjs'), recovery = require('./recovery-verifier.cjs');
const { initializeFixture, openAuthority } = require('./authority.cjs');
const { serve } = require('./server.cjs');
const { createFixtureClient } = require('./client.cjs');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const { fixture } = require(path.join(repo, 'tools/enrollment/tests/recovery-setup.cjs'));
const { createRevocationSession } = require(path.join(repo, 'tools/enrollment/shared/revocation-session.cjs'));
const { createRecoveryReplacementSession, signedBytes } = require(path.join(repo, 'tools/enrollment/shared/recovery-replacement-session.cjs'));
const pem = key => key.export({ type: 'spki', format: 'pem' });
async function setup(extra = false) {
  const f = fixture(); await f.submit();
  if (extra) f.store.append({ credentialId: 'other-phone', publicKey: c.randomBytes(32).toString('base64') }, f.store.snapshot().revision);
  const document = fs.readFileSync(f.filename, 'utf8'), scope = 'fixture:revocation', audience = 'fixture:authority', clientId = 'fixture-client';
  const policy = { document, recoveryId: f.store.snapshot().recovery[0].id, desktopPublicKey: f.options.authority.publicKey,
    browserPublicKeyJwk: f.options.registeredBrowser.publicKeyJwk, recoveryPublicKey: possession.publicKey(f.localCode(), scope) };
  const session = createRevocationSession({ ...f.options, recoveryId: policy.recoveryId, approveLocally: async () => ({ code: f.localCode(), confirmed: true }) });
  const context = session.publicContext.context;
  const bundle = { audience, scope, generation: 0, context,
    desktopSignature: c.sign(null, revocation.bytes('desktop', context), f.options.privateKey).toString('base64'),
    browserSignature: c.sign('sha256', revocation.bytes('browser', context), { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64') };
  bundle.recoverySignature = possession.sign(f.localCode(), scope, revocation.binding(bundle));
  bundle.browserBindingSignature = c.sign('sha256', revocation.binding(bundle), { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
  await session.submit({ clientId: f.options.registeredBrowser.clientId, browserSignature: bundle.browserSignature }, session.cookie, context.origin);
  const next = fs.readFileSync(f.filename);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-revoke-proof-fixture-')), filename = path.join(directory, 'authority.sqlite');
  const key = c.generateKeyPairSync('ed25519'), issuer = c.generateKeyPairSync('ed25519');
  initializeFixture(filename, { audience, scope, clientId, clientKey: f.options.authority.publicKey, issuerKey: pem(issuer.publicKey), revision: p.hash(document), recoveryPolicy: policy });
  let authority, server, client;
  async function start() {
    authority = openAuthority(filename, key.privateKey); server = await serve(authority);
    client = createFixtureClient({ url: 'http://127.0.0.1:' + server.address().port + '/rpc', audience, clientId, privateKey: f.options.privateKey, authorityPublicKey: pem(key.publicKey) });
  }
  await start();
  return { f, bundle, document, next, scope, audience, policy, get client() { return client; },
    async close() { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); authority.close(); },
    async restart() { await this.close(); await start(); } };
}
test('revocation requires all proofs and rejects wrong code', async () => {
  const x = await setup();
  try {
    for (const name of ['desktopSignature','browserSignature','recoverySignature','browserBindingSignature']) {
      await assert.rejects(x.client.call('prepare-revocation', { scope: x.scope, bundle: { ...x.bundle, [name]: Buffer.alloc(64).toString('base64') } }));
    }
    const wrong = 'KEYLESS-R1-' + c.randomBytes(24).toString('hex').toUpperCase().match(/.{8}/g).join('-');
    await assert.rejects(x.client.call('prepare-revocation', { scope: x.scope, bundle: { ...x.bundle, recoverySignature: possession.sign(wrong, x.scope, revocation.binding(x.bundle)) } }));
    assert(await x.client.accepts(x.scope, x.document));
  } finally { await x.close(); }
});
test('revocation rejects target, scope, expiry and operation substitution', async () => {
  const x = await setup();
  try {
    for (const change of [{ oldCredentialId: 'someone-else' }, { recoveryId: 'someone-else' }, { operation: 'recover' }, { origin: 'https://example.com' }, { expiresAt: Date.now() - 1 }, { trustRevision: '0'.repeat(64) }]) {
      await assert.rejects(x.client.call('prepare-revocation', { scope: x.scope, bundle: { ...x.bundle, context: { ...x.bundle.context, ...change } } }));
    }
    await assert.rejects(x.client.call('prepare-recovery', { scope: x.scope, bundle: x.bundle }));
    assert(await x.client.accepts(x.scope, x.document));
  } finally { await x.close(); }
});
test('revoked last phone denied after restart; matching document is not phone authorization', async () => {
  const x = await setup();
  try {
    const old = JSON.parse(x.document).credentials[0];
    assert(await x.client.authorizesPhone(x.scope, x.document, old.credentialId, old.publicKey));
    const pending = await x.client.call('prepare-revocation', { scope: x.scope, bundle: x.bundle });
    assert.equal(pending.nextRevision, p.hash(x.next));
    assert(!await x.client.authorizesPhone(x.scope, x.document, old.credentialId, old.publicKey));
    await x.restart();
    await assert.rejects(x.client.call('prepare-recovery', { scope: x.scope, bundle: x.bundle }));
    assert.equal((await x.client.call('prepare-revocation', { scope: x.scope, bundle: x.bundle })).phase, 'pending');
    await x.client.call('finish', { scope: x.scope, transactionId: x.bundle.context.transactionId, installedRevision: p.hash(x.next) });
    await x.restart();
    assert(await x.client.accepts(x.scope, x.next));
    assert(!await x.client.authorizesPhone(x.scope, x.next, old.credentialId, old.publicKey));
    assert(!await x.client.authorizesPhone(x.scope, x.document, old.credentialId, old.publicKey));
    await assert.rejects(x.client.call('prepare-revocation', { scope: x.scope, bundle: x.bundle }));
    assert.deepEqual(JSON.parse(x.next).recovery, JSON.parse(x.document).recovery);
  } finally { await x.close(); }
});
test('revocation preserves another trusted phone', async () => {
  const x = await setup(true);
  try {
    await x.client.call('prepare-revocation', { scope: x.scope, bundle: x.bundle });
    await x.client.call('finish', { scope: x.scope, transactionId: x.bundle.context.transactionId, installedRevision: p.hash(x.next) });
    const other = JSON.parse(x.next).credentials.find(phone => phone.credentialId === 'other-phone');
    assert(await x.client.authorizesPhone(x.scope, x.next, other.credentialId, other.publicKey));
  } finally { await x.close(); }
});
test('recovery remains possible after last-phone revocation without lost-phone signature', async () => {
  const x = await setup();
  try {
    await x.client.call('prepare-revocation', { scope: x.scope, bundle: x.bundle });
    await x.client.call('finish', { scope: x.scope, transactionId: x.bundle.context.transactionId, installedRevision: p.hash(x.next) });
    const phone = c.generateKeyPairSync('ed25519'); let code;
    const candidate = { credentialId: 'replacement', publicKey: Buffer.from(phone.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
    const session = createRecoveryReplacementSession({ ...x.f.options, candidate, recoveryId: x.policy.recoveryId,
      approveLocally: async data => { code = data.replacementCode; return { confirmed: true, code: x.f.localCode() }; } });
    const context = session.publicContext.context;
    const body = { clientId: x.f.options.registeredBrowser.clientId,
      phoneSignature: c.sign(null, signedBytes('phone', context), phone.privateKey).toString('base64'),
      browserSignature: c.sign('sha256', signedBytes('browser', context), { key: x.f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64') };
    await session.submit(body, session.cookie, context.origin);
    const bundle = { audience: x.audience, scope: x.scope, generation: 1, context, nextRecoveryPublicKey: possession.publicKey(code, x.scope),
      desktopSignature: session.publicContext.desktopSignature, phoneSignature: body.phoneSignature, browserSignature: body.browserSignature };
    const bound = recovery.binding(bundle);
    bundle.recoverySignature = possession.sign(x.f.localCode(), x.scope, bound);
    bundle.nextRecoverySignature = possession.sign(code, x.scope, bound);
    bundle.phoneBindingSignature = c.sign(null, bound, phone.privateKey).toString('base64');
    bundle.browserBindingSignature = c.sign('sha256', bound, { key: x.f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
    const after = fs.readFileSync(x.f.filename);
    assert.equal((await x.client.call('prepare-recovery', { scope: x.scope, bundle })).nextRevision, p.hash(after));
    await x.client.call('finish', { scope: x.scope, transactionId: context.transactionId, installedRevision: p.hash(after) });
    assert(await x.client.authorizesPhone(x.scope, after, candidate.credentialId, candidate.publicKey));
  } finally { await x.close(); }
});
