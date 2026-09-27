'use strict';
const c = require('node:crypto'), path = require('node:path');
const p = require('./protocol.cjs');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const { validateRecord } = require(path.join(repo, 'tools/enrollment/shared/recovery-code.cjs'));
const bytes = (role, context) => Buffer.from(JSON.stringify({ type: 'keyless-recovery-replacement-' + role + '-v1', context }));
const binding = bundle => Buffer.from(JSON.stringify({ type: 'keyless-anchor-recovery-binding-test-v1', audience: bundle.audience, scope: bundle.scope, generation: bundle.generation, context: bundle.context, nextRecoveryPublicKey: bundle.nextRecoveryPublicKey }));
const fp = key => p.hash(key.export({ type: 'spki', format: 'der' }));
function check(algorithm, message, key, signature) {
  if (typeof signature !== 'string') throw Error('Missing proof');
  const sig = Buffer.from(signature, 'base64');
  if (sig.length !== 64 || sig.toString('base64') !== signature || !c.verify(algorithm, message, key, sig)) throw Error('Proof refused');
}
function rawKey(phone) {
  p.exact(phone, 'credentialId,publicKey');
  if (typeof phone.credentialId !== 'string' || !phone.credentialId.trim() || phone.credentialId.length > 256 || typeof phone.publicKey !== 'string') throw Error('Invalid phone');
  const raw = Buffer.from(phone.publicKey, 'base64');
  if (raw.length !== 32 || raw.toString('base64') !== phone.publicKey) throw Error('Invalid phone key');
  return c.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), type: 'spki', format: 'der' });
}
function verifyRecovery(policy, state, audience, bundle) {
  p.exact(bundle, 'audience,scope,generation,context,nextRecoveryPublicKey,desktopSignature,phoneSignature,browserSignature,recoverySignature,nextRecoverySignature,phoneBindingSignature,browserBindingSignature');
  if (bundle.audience !== audience || bundle.scope !== state.scope || bundle.generation !== state.generation || state.phase !== 'active') throw Error('Stale scope');
  const context = bundle.context;
  p.exact(context, 'transactionId,nonce,expiresAt,appId,origin,desktopDeviceId,browserKeyFingerprint,trustRevision,recoveryId,oldCredentialId,candidate,replacementRecord');
  p.id(context.transactionId);
  if (typeof context.nonce !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(context.nonce) || !Number.isSafeInteger(context.expiresAt) || context.expiresAt <= Date.now() || context.expiresAt > Date.now() + 300000 || context.trustRevision !== state.revision || p.hash(policy.document) !== state.revision) throw Error('Expired or wrong revision');
  const document = JSON.parse(policy.document);
  const old = document.recovery.find(record => record.id === context.recoveryId);
  if (!old || old.credentialId !== context.oldCredentialId || old.id !== policy.recoveryId || ['appId','origin','desktopDeviceId'].some(field => context[field] !== old[field])) throw Error('Wrong recovery target');
  const replacement = validateRecord(context.replacementRecord), candidate = context.candidate;
  const phone = rawKey(candidate);
  if ([...document.credentials, ...(document.revoked || [])].some(item => item.credentialId === candidate.credentialId || item.publicKey === candidate.publicKey) ||
      document.recovery.some(record => record.id === replacement.id) || replacement.credentialId !== candidate.credentialId || replacement.publicKey !== candidate.publicKey ||
      ['appId','origin','desktopDeviceId'].some(field => replacement[field] !== old[field])) throw Error('Invalid replacement');
  const desktop = c.createPublicKey(policy.desktopPublicKey), browser = c.createPublicKey({ key: policy.browserPublicKeyJwk, format: 'jwk' });
  const nextRecovery = c.createPublicKey(bundle.nextRecoveryPublicKey), recovery = c.createPublicKey(policy.recoveryPublicKey);
  if (desktop.asymmetricKeyType !== 'ed25519' || recovery.asymmetricKeyType !== 'ed25519' || nextRecovery.asymmetricKeyType !== 'ed25519' ||
      policy.browserPublicKeyJwk.kty !== 'EC' || policy.browserPublicKeyJwk.crv !== 'P-256' || 'd' in policy.browserPublicKeyJwk || fp(browser) !== context.browserKeyFingerprint || fp(recovery) === fp(nextRecovery)) throw Error('Wrong key');
  check(null, bytes('desktop', context), desktop, bundle.desktopSignature);
  check(null, bytes('phone', context), phone, bundle.phoneSignature);
  const browserOptions = { key: browser, dsaEncoding: 'ieee-p1363' };
  check('sha256', bytes('browser', context), browserOptions, bundle.browserSignature);
  const bound = binding(bundle);
  check(null, bound, recovery, bundle.recoverySignature);
  check(null, bound, nextRecovery, bundle.nextRecoverySignature);
  check(null, bound, phone, bundle.phoneBindingSignature);
  check('sha256', bound, browserOptions, bundle.browserBindingSignature);
  // Derive the transition from current authority-held data; never accept a
  // caller-provided arbitrary next trust document or revision.
  const nextDocument = JSON.stringify({ version: 1,
    credentials: document.credentials.map(item => item.credentialId === old.credentialId ? candidate : item),
    recovery: [...document.recovery.filter(record => record.id !== old.id), replacement],
    revoked: [...(document.revoked || []).filter(item => item.credentialId !== old.credentialId), { credentialId: old.credentialId, publicKey: old.publicKey }] }, null, 2) + '\n';
  if (Buffer.byteLength(nextDocument) > 1048576) throw Error('Document too large');
  return { nextDocument, nextPolicy: { ...policy, document: nextDocument, recoveryId: replacement.id, recoveryPublicKey: bundle.nextRecoveryPublicKey }, transactionId: context.transactionId };
}
module.exports = { verifyRecovery, binding, check, fp, rawKey };
