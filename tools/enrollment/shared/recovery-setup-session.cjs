'use strict';
const { createPublicKey, createHash, randomBytes, randomUUID, randomInt, sign, verify, timingSafeEqual } = require('node:crypto');
const { generateRecoveryCode, validateRecord } = require('./recovery-code.cjs');
const fingerprint = key => createHash('sha256').update(key.export({ format: 'der', type: 'spki' })).digest('hex');
function canonical(context) {
  const record = validateRecord(context.recoveryRecord);
  for (const field of ['transactionId', 'nonce', 'appId', 'origin', 'desktopDeviceId']) {
    if (typeof context[field] !== 'string' || !context[field].trim() || context[field].length > 256) throw Error('Invalid recovery context');
  }
  if (!Number.isSafeInteger(context.expiresAt) || !/^[a-f0-9]{64}$/.test(context.trustRevision) || !/^[a-f0-9]{64}$/.test(context.browserKeyFingerprint) ||
      ['appId', 'origin', 'desktopDeviceId'].some(field => context[field] !== record[field])) throw Error('Invalid recovery scope');
  return JSON.stringify({ type: 'keyless-enable-recovery-v1', transactionId: context.transactionId, nonce: context.nonce,
    expiresAt: context.expiresAt, appId: context.appId, origin: context.origin, desktopDeviceId: context.desktopDeviceId,
    browserKeyFingerprint: context.browserKeyFingerprint, trustRevision: context.trustRevision, recoveryRecord: record });
}
function signedBytes(role, context) {
  if (!['phone', 'browser'].includes(role)) throw Error('Invalid recovery role');
  return Buffer.from(JSON.stringify({ type: 'keyless-recovery-setup-' + role + '-v1', setup: canonical(context) }));
}
function signature(value) {
  if (typeof value !== 'string') throw Error('Invalid signature');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length !== 64 || bytes.toString('base64') !== value) throw Error('Invalid signature');
  return bytes;
}
function same(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
function createRecoverySetupSession({ authority, privateKey, registeredBrowser, store, credentialId, confirmEnable, now = Date.now }) {
  if (authority?.version !== 1 || authority.purpose !== 'keyless-local-recovery-v1' || authority.origin !== 'http://localhost:4000') throw Error('Explicit recovery authority required');
  const desktop = createPublicKey(authority.publicKey);
  if (desktop.asymmetricKeyType !== 'ed25519' || fingerprint(desktop) !== authority.publicKeyFingerprintSha256Spki || fingerprint(createPublicKey(privateKey)) !== fingerprint(desktop)) throw Error('Invalid recovery authority');
  const jwk = registeredBrowser?.publicKeyJwk;
  if (registeredBrowser.version !== 1 || registeredBrowser.origin !== authority.origin || typeof registeredBrowser.clientId !== 'string' || !registeredBrowser.clientId ||
      !jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || 'd' in jwk) throw Error('Existing registered browser required');
  const browser = createPublicKey({ key: jwk, format: 'jwk' });
  if (typeof confirmEnable !== 'function') throw Error('Local approval required');
  const state = store.snapshot(), phone = state.credentials.find(entry => entry.credentialId === credentialId);
  if (!phone) throw Error('Trusted phone required');
  const draft = generateRecoveryCode({ ...phone, appId: authority.appId, origin: authority.origin, desktopDeviceId: authority.desktopDeviceId });
  const phoneKey = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(phone.publicKey, 'base64')]), format: 'der', type: 'spki' });
  const context = Object.freeze({ transactionId: randomUUID(), nonce: randomBytes(32).toString('base64url'), expiresAt: now() + 300000,
    appId: authority.appId, origin: authority.origin, desktopDeviceId: authority.desktopDeviceId,
    browserKeyFingerprint: fingerprint(browser), trustRevision: state.revision, recoveryRecord: draft.record });
  canonical(context);
  const unsigned = { type: 'keyless-recovery-setup-request-v1', context };
  const request = Object.freeze({ ...unsigned, signature: sign(null, Buffer.from(JSON.stringify(unsigned)), privateKey).toString('base64') });
  const cookie = randomBytes(32).toString('base64url'), setupCode = String(randomInt(10000000, 100000000));
  const controller = new AbortController();
  let attempts = 0, used = false, busy = false;
  function cancel() { used = true; controller.abort(); draft.code = ''; }
  function check() { if (controller.signal.aborted || now() >= context.expiresAt) throw Error('Recovery setup cancelled or expired'); }
  return {
    request, cookie, setupCode, publicContext: Object.freeze({ context, clientId: registeredBrowser.clientId }), cancel,
    async submit(body, suppliedCookie, origin) {
      check();
      if (used || busy || attempts >= 5 || !same(cookie, suppliedCookie) || origin !== authority.origin || body?.clientId !== registeredBrowser.clientId) throw Error('Original setup browser required');
      attempts++;
      if (!same(body.code, setupCode)) throw Error('Invalid setup code');
      const response = body.phoneResponse;
      if (response?.type !== 'keyless-recovery-setup-response-v1' || response.transactionId !== context.transactionId || response.credentialId !== credentialId ||
          !verify(null, signedBytes('phone', context), phoneKey, signature(response.signature)) ||
          !verify('sha256', signedBytes('browser', context), { key: browser, dsaEncoding: 'ieee-p1363' }, signature(body.browserSignature))) throw Error('Recovery approvals refused');
      if (store.snapshot().revision !== context.trustRevision) { cancel(); throw Error('Trust changed'); }
      used = true; busy = true;
      try {
        // The secret goes only to the local terminal callback, never an HTTP result.
        if (!await confirmEnable({ context, code: draft.code }, controller.signal)) throw Error('Local recovery approval refused');
        check();
        const result = store.enable(draft.record, context.trustRevision);
        if (result?.status !== 'recovery-enabled') throw Error('Recovery persistence not confirmed');
        return { status: result.status, credentialId, recoveryId: draft.record.id };
      } finally { busy = false; draft.code = ''; }
    },
  };
}
module.exports = { createRecoverySetupSession, canonical, signedBytes };
