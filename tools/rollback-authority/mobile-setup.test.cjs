'use strict';
const { test } = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), vm = require('node:vm'), c = require('node:crypto');
const { createRequire } = require('node:module');
const { buildMobile } = require('./build-mobile-fixture.cjs');
const { binding } = require('./lifecycle-verifier.cjs'), possession = require('./recovery-possession.cjs'), p = require('./protocol.cjs');
const { initializeFixture, openAuthority } = require('./authority.cjs'), { serve } = require('./server.cjs'), { createFixtureClient } = require('./client.cjs');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const local = createRequire(path.join(repo, 'mobile/package.json')), ts = local('typescript'), base64 = local('base64-js');
const { fixture } = require(path.join(repo, 'tools/enrollment/tests/recovery-setup.cjs'));
const compiled = ts.transpileModule(fs.readFileSync(buildMobile(), 'utf8'), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true }, reportDiagnostics: true });
assert(!compiled.diagnostics?.some(d => d.category === ts.DiagnosticCategory.Error));
const scope = 'fixture:mobile-setup', audience = 'fixture:mobile-authority', expected = { scope, audience };
const pem = key => key.export({ type: 'spki', format: 'pem' });
async function input() {
  const f = fixture(), document = fs.readFileSync(f.filename, 'utf8'); await f.submit();
  const bundle = { audience, scope, generation: 0, context: f.session.request.context, recoveryPublicKey: possession.publicKey(f.localCode(), scope),
    desktopSignature: f.session.request.signature, browserSignature: f.body.browserSignature };
  const bytes = binding('setup', bundle);
  bundle.desktopBindingSignature = c.sign(null, bytes, f.options.privateKey).toString('base64');
  bundle.browserBindingSignature = c.sign('sha256', bytes, { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
  bundle.recoverySignature = possession.sign(f.localCode(), scope, bytes);
  const request = { type: 'keyless-anchor-mobile-setup-test-v1', audience, scope, generation: 0, request: f.session.request,
    recoveryPublicKey: bundle.recoveryPublicKey, desktopBindingSignature: bundle.desktopBindingSignature };
  return { f, request, bundle, document };
}
function mobile(f, authenticate = async () => ({ success: true })) {
  const jwk = f.phone.privateKey.export({ format: 'jwk' }), secret = Buffer.concat([Buffer.from(jwk.d, 'base64url'), Buffer.from(jwk.x, 'base64url')]).toString('base64');
  const values = { keyless_credential_id: 'fixture-phone', keyless_public_key: Buffer.from(jwk.x, 'base64url').toString('base64'), keyless_private_key: secret };
  const events = []; let secretBuffer, clock = Date.now(); const exports = {};
  vm.runInNewContext(compiled.outputText, { exports, URL, TextEncoder, Uint8Array, Date: class extends Date { static now() { return clock; } }, require: name => {
    if (name === 'expo-secure-store') return { getItemAsync: async key => { events.push(key); return values[key]; } };
    if (name === 'expo-local-authentication') return { hasHardwareAsync: async () => true, isEnrolledAsync: async () => true, authenticateAsync: options => {
      events.push('biometric'); assert.equal(options.disableDeviceFallback, true); assert.equal(options.biometricsSecurityLevel, 'strong'); return authenticate(); } };
    if (name === 'base64-js') return { ...base64, toByteArray: value => { const bytes = base64.toByteArray(value); if (value === secret) secretBuffer = bytes; return bytes; } };
    if (name === 'tweetnacl') return local(name);
    if (name === './enrollment-authority') return { loadEnrollmentAuthority: async () => ({ appId: f.options.authority.appId, origin: f.options.authority.origin, desktopDeviceId: f.options.authority.desktopDeviceId,
      publicKey: Buffer.from(c.createPublicKey(f.options.authority.publicKey).export({ format: 'jwk' }).x, 'base64url').toString('base64') }) };
    throw Error('Unexpected dependency: ' + name);
  } });
  return { api: exports, events, values, buffer: () => secretBuffer, advance: n => clock += n };
}
test('mobile produces both proofs accepted by independent HTTP authority', async () => {
  const x = await input(), m = mobile(x.f);
  const review = await m.api.reviewAuthorityRecoverySetup(JSON.stringify(x.request), expected);
  const result = await review.approve();
  assert(m.events.indexOf('biometric') < m.events.indexOf('keyless_private_key'));
  assert.equal(m.events.filter(event => event === 'biometric').length, 1);
  assert(m.buffer().every(byte => byte === 0)); await assert.rejects(review.approve());
  const policy = { document: x.document, desktopPublicKey: x.f.options.authority.publicKey, browserPublicKeyJwk: x.f.options.registeredBrowser.publicKeyJwk,
    application: { appId: x.f.options.authority.appId, origin: x.f.options.authority.origin, desktopDeviceId: x.f.options.authority.desktopDeviceId }, setupCredentialId: 'fixture-phone', recoveryId: null };
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-mobile-anchor-')), filename = path.join(directory, 'authority.sqlite');
  const key = c.generateKeyPairSync('ed25519'), issuer = c.generateKeyPairSync('ed25519');
  initializeFixture(filename, { audience, scope, clientId: 'fixture-client', clientKey: x.f.options.authority.publicKey, issuerKey: pem(issuer.publicKey), revision: p.hash(x.document), recoveryPolicy: policy });
  const authority = openAuthority(filename, key.privateKey), server = await serve(authority);
  try {
    const client = createFixtureClient({ url: 'http://127.0.0.1:' + server.address().port + '/rpc', audience, scope, clientId: 'fixture-client', privateKey: x.f.options.privateKey, authorityPublicKey: pem(key.publicKey) });
    const pending = await client.call('prepare-setup', { scope, bundle: { ...x.bundle, phoneSignature: result.signature, phoneBindingSignature: result.phoneBindingSignature } });
    assert.equal(pending.nextRevision, p.hash(fs.readFileSync(x.f.filename)));
    assert(!JSON.stringify(result).includes(x.f.localCode()));
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); authority.close(); }
});
test('wrong authority, key, desktop signature and legacy request rejected before private access', async () => {
  const x = await input();
  for (const modify of [r => ({ ...r, audience: 'fixture:other' }), r => ({ ...r, scope: 'fixture:other' }), r => ({ ...r, generation: -1 }),
    r => ({ ...r, recoveryPublicKey: pem(c.generateKeyPairSync('ed25519').publicKey) }),
    r => ({ ...r, desktopBindingSignature: Buffer.alloc(64).toString('base64') }),
    r => ({ ...r, extra: true }), r => r.request]) {
    const m = mobile(x.f); await assert.rejects(m.api.reviewAuthorityRecoverySetup(JSON.stringify(modify(x.request)), expected));
    assert(!m.events.includes('biometric')); assert(!m.events.includes('keyless_private_key'));
  }
});
test('cancelled biometric and wrong phone do not read the private key', async () => {
  const x = await input();
  for (const wrongPhone of [false, true]) {
    const m = mobile(x.f, async () => ({ success: false })); if (wrongPhone) m.values.keyless_credential_id = 'other';
    const review = await m.api.reviewAuthorityRecoverySetup(JSON.stringify(x.request), expected);
    await assert.rejects(review.approve()); assert(!m.events.includes('keyless_private_key'));
  }
});
test('cancel or expiry during biometrics blocks private-key access', async () => {
  for (const expired of [false, true]) {
    const x = await input(); let release;
    const m = mobile(x.f, () => new Promise(resolve => release = resolve));
    const review = await m.api.reviewAuthorityRecoverySetup(JSON.stringify(x.request), expected);
    const approving = review.approve(); while (!release) await new Promise(resolve => setImmediate(resolve));
    if (expired) m.advance(300001); else review.cancel();
    release({ success: true }); await assert.rejects(approving); assert(!m.events.includes('keyless_private_key'));
  }
});
test('identity change during approval produces no signatures and wipes decoded secret', async () => {
  const x = await input(); let m;
  m = mobile(x.f, async () => { m.values.keyless_credential_id = 'changed'; return { success: true }; });
  const review = await m.api.reviewAuthorityRecoverySetup(JSON.stringify(x.request), expected);
  await assert.rejects(review.approve()); assert(m.buffer().every(byte => byte === 0));
});
