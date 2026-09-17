'use strict';
const assert = require('node:assert/strict'), c = require('node:crypto'), fs = require('node:fs');
const { fixture: setup } = require('./recovery-setup.cjs');
const { createRecoveryReplacementSession, signedBytes } = require('../shared/recovery-replacement-session.cjs');
const { verifyRecoveryCode } = require('../shared/recovery-code.cjs');
async function fixture(approve) {
  const f = setup(); await f.submit();
  const phone = c.generateKeyPairSync('ed25519'), oldCode = f.localCode();
  const candidate = { credentialId: 'replacement-fixture', publicKey: Buffer.from(phone.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
  let calls = 0, replacementCode;
  const options = { ...f.options, recoveryId: f.store.snapshot().recovery[0].id, candidate,
    approveLocally: async (data, signal) => { calls++; replacementCode = data.replacementCode; return approve ? approve(data, signal) : { code: oldCode, confirmed: true }; } };
  const session = createRecoveryReplacementSession(options), context = session.publicContext.context;
  const body = { clientId: options.registeredBrowser.clientId,
    phoneSignature: c.sign(null, signedBytes('phone', context), phone.privateKey).toString('base64'),
    browserSignature: c.sign('sha256', signedBytes('browser', context), { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64') };
  return { ...f, options, session, body, context, oldCode, replacementPhone: phone, calls: () => calls, replacementCode: () => replacementCode,
    submit: (b = body, cookie = session.cookie, origin = options.authority.origin) => session.submit(b, cookie, origin) };
}
module.exports = { fixture };
if (require.main === module) (async () => {
  let f = await fixture(); const result = await f.submit();
  assert.equal(result.status, 'phone-recovered'); assert(result.oldCodeRejected && result.oldPhoneRemoved);
  const state = f.store.snapshot(); assert.equal(state.credentials[0].credentialId, 'replacement-fixture');
  assert(verifyRecoveryCode(state.recovery[0], f.replacementCode())); assert(!verifyRecoveryCode(state.recovery[0], f.oldCode));
  assert(!JSON.stringify([f.session.publicContext, result, state]).includes(f.oldCode));
  assert(!JSON.stringify([f.session.publicContext, result, state]).includes(f.replacementCode()));
  await assert.rejects(f.submit());
  for (const field of ['phoneSignature', 'browserSignature']) {
    f = await fixture(); const before = f.store.snapshot().revision;
    for (let i = 0; i < 5; i++) await assert.rejects(f.submit({ ...f.body, [field]: Buffer.alloc(64).toString('base64') }));
    await assert.rejects(f.submit()); assert.equal(f.calls(), 0); assert.equal(f.store.snapshot().revision, before);
  }
  for (const approval of [{ code: 'wrong', confirmed: true }, { code: '', confirmed: false }]) {
    f = await fixture(async () => ({ ...approval })); const before = f.store.snapshot().revision;
    await assert.rejects(f.submit()); assert.equal(f.store.snapshot().revision, before);
  }
  f = await fixture(); await assert.rejects(f.submit(f.body, 'bad')); await assert.rejects(f.submit(f.body, f.session.cookie, 'http://evil.test')); assert.equal(f.calls(), 0);
  f = await fixture(); f.advance(300000); await assert.rejects(f.submit()); assert.equal(f.calls(), 0);
  f = await fixture(); fs.appendFileSync(f.filename, ' '); await assert.rejects(f.submit()); assert.equal(f.calls(), 0);
  f = await fixture(async () => { fs.appendFileSync(f.filename, ' '); return { code: f.oldCode, confirmed: true }; });
  await assert.rejects(f.submit()); assert.equal(f.store.snapshot().credentials[0].credentialId, 'fixture-phone');
  let release; f = await fixture(() => new Promise(resolve => { release = resolve; }));
  const before = f.store.snapshot().revision, pending = f.submit(); await assert.rejects(f.submit()); f.session.cancel();
  release({ code: f.oldCode, confirmed: true }); await assert.rejects(pending); assert.equal(f.store.snapshot().revision, before);
  f = await fixture(async () => { f.advance(300000); return { code: f.oldCode, confirmed: true }; }); await assert.rejects(f.submit());
  f = await fixture(); assert.throws(() => createRecoveryReplacementSession({ ...f.options, authority: { ...f.options.authority, purpose: 'keyless-local-first-phone-enrollment-v1' } }));
  const other = await fixture(); await assert.rejects(f.submit(other.body)); assert.equal(f.calls(), 0);
  console.log('PASS: recovery replacement requires scoped phone/browser/desktop proofs, local code and approval; expiry, replay, cancellation, stale trust and wrong codes fail closed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
