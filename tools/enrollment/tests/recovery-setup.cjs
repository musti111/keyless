'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path'), os = require('node:os'), crypto = require('node:crypto');
const { createRecoveryStore } = require('../shared/recovery-store.cjs');
const { createRecoverySetupSession, signedBytes } = require('../shared/recovery-setup-session.cjs');
const { verifyRecoveryCode } = require('../shared/recovery-code.cjs');
function fixture(confirm = async () => true) {
  const desktop = crypto.generateKeyPairSync('ed25519'), phone = crypto.generateKeyPairSync('ed25519');
  const browser = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-recovery-setup-'));
  const filename = path.join(directory, 'trusted-phone-keys.json');
  const candidate = { credentialId: 'fixture-phone', publicKey: Buffer.from(phone.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
  fs.writeFileSync(filename, JSON.stringify({ version: 1, credentials: [candidate] }));
  const authority = { version: 1, purpose: 'keyless-local-recovery-v1', appId: 'web-demo', origin: 'http://localhost:4000', desktopDeviceId: 'fixture-pc',
    publicKey: desktop.publicKey.export({ format: 'pem', type: 'spki' }), publicKeyFingerprintSha256Spki: crypto.createHash('sha256').update(desktop.publicKey.export({ format: 'der', type: 'spki' })).digest('hex') };
  const store = createRecoveryStore(directory); let localCode, localCalls = 0, clock = Date.now();
  const options = { authority, privateKey: desktop.privateKey,
    registeredBrowser: { version: 1, clientId: 'fixture-browser', origin: authority.origin, publicKeyJwk: browser.publicKey.export({ format: 'jwk' }) },
    store, credentialId: candidate.credentialId, now: () => clock,
    confirmEnable: async (data, signal) => { localCalls++; localCode = data.code; return confirm(data, signal); } };
  const session = createRecoverySetupSession(options), context = session.request.context;
  const body = { clientId: 'fixture-browser', code: session.setupCode,
    phoneResponse: { type: 'keyless-recovery-setup-response-v1', transactionId: context.transactionId, credentialId: candidate.credentialId,
      signature: crypto.sign(null, signedBytes('phone', context), phone.privateKey).toString('base64') },
    browserSignature: crypto.sign('sha256', signedBytes('browser', context), { key: browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64') };
  return { session, context, body, store, options, filename, phone, browser, localCalls: () => localCalls, localCode: () => localCode, advance: n => { clock += n; },
    submit: (value = body, cookie = session.cookie, origin = authority.origin) => session.submit(value, cookie, origin) };
}
module.exports = { fixture };
if (require.main === module) (async () => {
  let f = fixture();
  const result = await f.submit();
  assert.equal(result.status, 'recovery-enabled');
  const record = f.store.snapshot().recovery[0];
  assert(verifyRecoveryCode(record, f.localCode()));
  assert(!JSON.stringify([f.session.request, f.session.publicContext, result]).includes(f.localCode()));
  assert(!fs.readFileSync(f.filename, 'utf8').includes(f.localCode()));
  await assert.rejects(f.submit());
  for (const modify of [b => ({ ...b, code: 'wrong' }), b => ({ ...b, clientId: 'other' }),
    b => ({ ...b, browserSignature: Buffer.alloc(64).toString('base64') }),
    b => ({ ...b, phoneResponse: { ...b.phoneResponse, signature: Buffer.alloc(64).toString('base64') } }),
    b => ({ ...b, phoneResponse: { ...b.phoneResponse, transactionId: 'other' } })]) {
    f = fixture(); await assert.rejects(f.submit(modify(f.body))); assert.equal(f.localCalls(), 0); assert.equal(f.store.snapshot().recovery.length, 0);
    assert.equal((await f.submit()).status, 'recovery-enabled');
  }
  f = fixture(); await assert.rejects(f.submit(f.body, 'wrong')); await assert.rejects(f.submit(f.body, f.session.cookie, 'http://evil.test'));
  assert.equal(f.localCalls(), 0);
  for (let i = 0; i < 5; i++) await assert.rejects(f.submit({ ...f.body, code: 'bad' }));
  await assert.rejects(f.submit());
  f = fixture(async () => false); await assert.rejects(f.submit()); assert.equal(f.store.snapshot().recovery.length, 0);
  f = fixture(); f.advance(300000); await assert.rejects(f.submit()); assert.equal(f.localCalls(), 0);
  f = fixture(); f.session.cancel(); await assert.rejects(f.submit());
  let release; f = fixture(() => new Promise(resolve => { release = resolve; }));
  const pending = f.submit(); await assert.rejects(f.submit()); f.session.cancel(); release(true); await assert.rejects(pending);
  assert.equal(f.store.snapshot().recovery.length, 0);
  f = fixture(); fs.appendFileSync(f.filename, ' '); await assert.rejects(f.submit()); assert.equal(f.localCalls(), 0);
  f = fixture(); assert.throws(() => createRecoverySetupSession({ ...f.options, authority: { ...f.options.authority, purpose: 'keyless-local-first-phone-enrollment-v1' } }));
  console.log('PASS: recovery setup requires distinct phone/browser proofs, local save confirmation, current trust, original browser, explicit recovery authority and unexpired single-use context.');
  console.log('PASS: secret never enters public request/response or persisted trust; wrong proofs, five guesses, cancellation, expiry, concurrent submissions and stale trust do not enable recovery.');
})().catch(error => { console.error(error); process.exitCode = 1; });
