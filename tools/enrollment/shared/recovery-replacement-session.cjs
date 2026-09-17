'use strict';
const c = require('node:crypto');
const { generateRecoveryCode, verifyRecoveryCode } = require('./recovery-code.cjs');
const fingerprint = key => c.createHash('sha256').update(key.export({ format: 'der', type: 'spki' })).digest('hex');
function signedBytes(role, context) {
  if (!['phone', 'browser', 'desktop'].includes(role)) throw Error('Invalid role');
  return Buffer.from(JSON.stringify({ type: 'keyless-recovery-replacement-' + role + '-v1', context }));
}
function signature(value) {
  if (typeof value !== 'string') throw Error('Invalid proof');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length !== 64 || bytes.toString('base64') !== value) throw Error('Invalid proof');
  return bytes;
}
function createRecoveryReplacementSession({ authority, privateKey, registeredBrowser, store, recoveryId, candidate, approveLocally, now = Date.now }) {
  if (authority?.version !== 1 || authority.purpose !== 'keyless-local-recovery-v1' || authority.origin !== 'http://localhost:4000') throw Error('Explicit recovery authority required');
  const desktop = c.createPublicKey(authority.publicKey);
  if (desktop.asymmetricKeyType !== 'ed25519' || fingerprint(desktop) !== authority.publicKeyFingerprintSha256Spki || fingerprint(c.createPublicKey(privateKey)) !== fingerprint(desktop)) throw Error('Invalid authority');
  const jwk = registeredBrowser?.publicKeyJwk;
  if (registeredBrowser?.version !== 1 || registeredBrowser.origin !== authority.origin || typeof registeredBrowser.clientId !== 'string' || !registeredBrowser.clientId || jwk?.kty !== 'EC' || jwk.crv !== 'P-256' || 'd' in jwk) throw Error('Registered browser required');
  if (typeof approveLocally !== 'function') throw Error('Local approval required');
  const browser = c.createPublicKey({ key: jwk, format: 'jwk' }), state = store.snapshot();
  const old = state.recovery.find(r => r.id === recoveryId);
  if (!old || ['appId', 'origin', 'desktopDeviceId'].some(field => old[field] !== authority[field])) throw Error('Recovery scope mismatch');
  const clean = Object.freeze({ credentialId: candidate?.credentialId, publicKey: candidate?.publicKey });
  const draft = generateRecoveryCode({ ...old, ...clean }); // Validates the replacement identity.
  if (state.credentials.some(p => p.credentialId === clean.credentialId || p.publicKey === clean.publicKey)) throw Error('New identity required');
  const phone = c.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(clean.publicKey, 'base64')]), type: 'spki', format: 'der' });
  const context = Object.freeze({ transactionId: c.randomUUID(), nonce: c.randomBytes(32).toString('base64url'), expiresAt: now() + 300000,
    appId: old.appId, origin: old.origin, desktopDeviceId: old.desktopDeviceId, browserKeyFingerprint: fingerprint(browser),
    trustRevision: state.revision, recoveryId, oldCredentialId: old.credentialId, candidate: clean, replacementRecord: draft.record });
  const desktopSignature = c.sign(null, signedBytes('desktop', context), privateKey).toString('base64');
  const cookie = c.randomBytes(32).toString('base64url'), controller = new AbortController();
  let used = false, attempts = 0;
  function check() { if (controller.signal.aborted || now() >= context.expiresAt) throw Error('Recovery expired or cancelled'); }
  function cancel() { used = true; draft.code = ''; controller.abort(); }
  return { cookie, publicContext: Object.freeze({ context, clientId: registeredBrowser.clientId, desktopSignature }), cancel,
    async submit(body, suppliedCookie, origin) {
      check();
      if (used || attempts >= 5 || suppliedCookie !== cookie || origin !== old.origin || body?.clientId !== registeredBrowser.clientId) throw Error('Original browser required');
      attempts++;
      if (!c.verify(null, signedBytes('desktop', context), desktop, signature(desktopSignature)) ||
          !c.verify(null, signedBytes('phone', context), phone, signature(body.phoneSignature)) ||
          !c.verify('sha256', signedBytes('browser', context), { key: browser, dsaEncoding: 'ieee-p1363' }, signature(body.browserSignature))) throw Error('Recovery proofs refused');
      if (store.snapshot().revision !== context.trustRevision) { cancel(); throw Error('Trust changed'); }
      used = true;
      let approval;
      try {
        // This callback is local-only. Neither code is accepted from or returned to HTTP.
        approval = await approveLocally({ context, replacementCode: draft.code }, controller.signal);
        check();
        if (approval?.confirmed !== true || !verifyRecoveryCode(old, approval.code)) throw Error('Local recovery approval refused');
        const result = store.replace({ recoveryId, code: approval.code, candidate: clean, replacementRecord: draft.record }, context.trustRevision);
        const after = store.snapshot();
        if (result.status !== 'phone-recovered' || after.credentials.some(p => p.credentialId === old.credentialId || p.publicKey === old.publicKey) ||
            after.recovery.some(r => r.id === recoveryId || verifyRecoveryCode(r, approval.code)) ||
            !after.credentials.some(p => p.credentialId === clean.credentialId && p.publicKey === clean.publicKey) ||
            state.credentials.filter(p => p.credentialId !== old.credentialId).some(p => !after.credentials.some(q => q.credentialId === p.credentialId && q.publicKey === p.publicKey))) throw Error('Post-recovery verification failed');
        return { status: 'phone-recovered', credentialId: clean.credentialId, oldCodeRejected: true, oldPhoneRemoved: true };
      } finally { draft.code = ''; if (approval) approval.code = ''; }
    }
  };
}
module.exports = { createRecoveryReplacementSession, signedBytes };
