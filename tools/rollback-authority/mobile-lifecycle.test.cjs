'use strict';
const { test } = require('node:test'), assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path'), c = require('node:crypto');
const { buildLifecycle } = require('./build-mobile-lifecycle-fixture.cjs'); buildLifecycle();
const { mobileHarness } = require('./mobile-harness.cjs');
const possession = require('./recovery-possession.cjs'), p = require('./protocol.cjs');
const recovery = require('./recovery-verifier.cjs'), lifecycle = require('./lifecycle-verifier.cjs');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const { fixture: recoveryFixture } = require(path.join(repo, 'tools/enrollment/tests/recovery-replacement.cjs'));
const { fixture: setupFixture } = require(path.join(repo, 'tools/enrollment/tests/recovery-setup.cjs'));
const { startAdditionalPhoneSession } = require(path.join(repo, 'tools/enrollment/shared/additional-phone-session.cjs'));
const addProof = require(path.join(repo, 'tools/enrollment/shared/additional-phone-proof.cjs'));
const scope = 'fixture:mobile-lifecycle', audience = 'fixture:mobile-authority', expected = { scope, audience };
const signed = (key, bytes) => c.sign(null, bytes, key).toString('base64');
async function replacement() {
  const f = await recoveryFixture(), document = fs.readFileSync(f.filename, 'utf8'); await f.submit();
  const bundle = { audience, scope, generation: 0, context: f.context, nextRecoveryPublicKey: possession.publicKey(f.replacementCode(), scope), desktopSignature: f.session.publicContext.desktopSignature, browserSignature: f.body.browserSignature };
  const bound = recovery.binding(bundle);
  bundle.recoverySignature = possession.sign(f.oldCode, scope, bound); bundle.nextRecoverySignature = possession.sign(f.replacementCode(), scope, bound);
  bundle.browserBindingSignature = c.sign('sha256', bound, { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
  const request = { type: 'keyless-anchor-mobile-recovery-test-v1', audience, scope, generation: 0, nextRecoveryPublicKey: bundle.nextRecoveryPublicKey,
    desktopBindingSignature: signed(f.options.privateKey, bound), request: { type: 'keyless-recovery-replacement-request-v1', context: f.context, signature: bundle.desktopSignature } };
  const policy = { document, recoveryId: f.context.recoveryId, recoveryPublicKey: possession.publicKey(f.oldCode, scope), desktopPublicKey: f.options.authority.publicKey, browserPublicKeyJwk: f.options.registeredBrowser.publicKeyJwk };
  return { f, request, bundle, policy, state: { scope, generation: 0, phase: 'active', revision: p.hash(document) },
    harness: authenticate => mobileHarness({ identity: f.replacementPhone, credentialId: f.context.candidate.credentialId, authority: f.options.authority, authenticate }) };
}
async function addition() {
  const f = setupFixture(); await f.submit(); const document = fs.readFileSync(f.filename, 'utf8'), phone = c.generateKeyPairSync('ed25519');
  const candidate = { credentialId: 'new-fixture-phone', publicKey: Buffer.from(phone.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
  const session = startAdditionalPhoneSession({ authority: { ...f.options.authority, purpose: 'keyless-local-add-phone-enrollment-v1' }, privateKey: f.options.privateKey,
    registeredBrowser: f.options.registeredBrowser, store: f.store, authorizingCredentialId: 'fixture-phone', candidate, confirmCandidate: async () => true });
  const context = session.publicContext.context;
  const bundle = { audience, scope, generation: 0, context, candidate, desktopSignature: signed(f.options.privateKey, addProof.signedBytes('desktop', context, candidate)),
    browserSignature: c.sign('sha256', addProof.signedBytes('browser', context, candidate), { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64') };
  const bound = lifecycle.binding('add-phone', bundle);
  bundle.desktopBindingSignature = signed(f.options.privateKey, bound);
  bundle.browserBindingSignature = c.sign('sha256', bound, { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
  const requests = Object.fromEntries(['phone','existing-phone'].map(role => [role, { type: 'keyless-anchor-mobile-add-phone-test-v1', audience, scope, generation: 0, desktopBindingSignature: bundle.desktopBindingSignature,
    request: session.requests[role === 'phone' ? 'phone' : 'existingPhone'] }]));
  const policy = { document, recoveryId: f.store.snapshot().recovery[0].id, recoveryPublicKey: possession.publicKey(f.localCode(), scope), desktopPublicKey: f.options.authority.publicKey, browserPublicKeyJwk: f.options.registeredBrowser.publicKeyJwk };
  return { f, requests, bundle, policy, state: { scope, generation: 0, phase: 'active', revision: p.hash(document) },
    harness: (role, authenticate) => mobileHarness({ identity: role === 'phone' ? phone : f.phone, credentialId: role === 'phone' ? candidate.credentialId : 'fixture-phone', authority: f.options.authority, authenticate }) };
}
test('mobile replacement signs proofs verified by independent service logic', async () => {
  const x = await replacement(), m = x.harness();
  const review = await m.load('recovery-replacement-authority').reviewAuthorityRecoveryReplacement(JSON.stringify(x.request), expected);
  const result = await review.approve();
  const verified = recovery.verifyRecovery(x.policy, x.state, audience, { ...x.bundle, phoneSignature: result.signature, phoneBindingSignature: result.phoneBindingSignature });
  assert.equal(verified.nextDocument, fs.readFileSync(x.f.filename, 'utf8'));
  assert.equal(m.events.filter(event => event === 'biometric').length, 1); assert(m.buffer().every(byte => byte === 0));
  await assert.rejects(review.approve());
});
test('two distinct mobile roles authorize addition; swapped signatures refused', async () => {
  const x = await addition(), results = {};
  for (const role of ['phone','existing-phone']) {
    const m = x.harness(role), review = await m.load('additional-phone-request-authority').reviewAuthorityAdditionalPhone(JSON.stringify(x.requests[role]), expected);
    results[role] = await review.approve();
    assert.equal(m.events.filter(event => event === 'biometric').length, 1); assert(m.events.indexOf('biometric') < m.events.indexOf('keyless_private_key')); assert(m.buffer().every(byte => byte === 0));
    await assert.rejects(review.approve());
  }
  const bundle = { ...x.bundle, phoneSignature: results.phone.signature, phoneBindingSignature: results.phone.bindingSignature,
    existingPhoneSignature: results['existing-phone'].signature, existingPhoneBindingSignature: results['existing-phone'].bindingSignature };
  const verified = lifecycle.verifyAddition(x.policy, x.state, audience, bundle);
  assert.equal(JSON.parse(verified.nextDocument).credentials.length, 2);
  assert.throws(() => lifecycle.verifyAddition(x.policy, x.state, audience, { ...bundle, existingPhoneSignature: bundle.phoneSignature }));
});
test('new phone cannot act as existing phone, or existing phone as candidate', async () => {
  const x = await addition();
  for (const role of ['phone','existing-phone']) {
    const m = x.harness(role === 'phone' ? 'existing-phone' : 'phone');
    const review = await m.load('additional-phone-request-authority').reviewAuthorityAdditionalPhone(JSON.stringify(x.requests[role]), expected);
    await assert.rejects(review.approve()); assert(!m.events.includes('biometric')); assert(!m.events.includes('keyless_private_key'));
  }
});
test('tampered authority bindings rejected on both mobile paths', async () => {
  const r = await replacement(), a = await addition();
  for (const operation of ['recovery','add-phone']) {
    for (const modification of [{ generation: 99 }, { audience: 'fixture:other' }, { desktopBindingSignature: Buffer.alloc(64).toString('base64') }]) {
      const m = operation === 'recovery' ? r.harness() : a.harness('phone');
      const request = operation === 'recovery' ? r.request : a.requests.phone;
      const fn = operation === 'recovery' ? m.load('recovery-replacement-authority').reviewAuthorityRecoveryReplacement : m.load('additional-phone-request-authority').reviewAuthorityAdditionalPhone;
      await assert.rejects(fn(JSON.stringify({ ...request, ...modification }), expected)); assert(!m.events.includes('keyless_private_key'));
    }
  }
});
test('both mobile paths cancel safely during biometrics and reject concurrent approval', async () => {
  for (const operation of ['recovery','add-phone']) {
    const x = operation === 'recovery' ? await replacement() : await addition(); let release;
    const authenticate = () => new Promise(resolve => release = resolve);
    const m = operation === 'recovery' ? x.harness(authenticate) : x.harness('existing-phone', authenticate);
    const review = operation === 'recovery' ? await m.load('recovery-replacement-authority').reviewAuthorityRecoveryReplacement(JSON.stringify(x.request), expected) :
      await m.load('additional-phone-request-authority').reviewAuthorityAdditionalPhone(JSON.stringify(x.requests['existing-phone']), expected);
    const pending = review.approve(); while (!release) await new Promise(resolve => setImmediate(resolve));
    await assert.rejects(review.approve()); review.cancel(); release({ success: true });
    await assert.rejects(pending); assert(!m.events.includes('keyless_private_key'));
  }
});
