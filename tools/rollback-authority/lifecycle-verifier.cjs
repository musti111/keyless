'use strict';
const c = require('node:crypto'), path = require('node:path');
const p = require('./protocol.cjs');
const { check, fp, rawKey } = require('./recovery-verifier.cjs');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const setup = require(path.join(repo, 'tools/enrollment/shared/recovery-setup-session.cjs'));
const addition = require(path.join(repo, 'tools/enrollment/shared/additional-phone-proof.cjs'));
const { validateRecord } = require(path.join(repo, 'tools/enrollment/shared/recovery-code.cjs'));
function binding(operation, bundle) {
  const input = bundle.context;
  const context = operation === 'add-phone' ? { transactionId: input.transactionId, nonce: input.nonce, expiresAt: input.expiresAt,
    appId: input.appId, origin: input.origin, desktopDeviceId: input.desktopDeviceId, browserKeyFingerprint: input.browserKeyFingerprint,
    trustRevision: input.trustRevision, authorizingCredentialId: input.authorizingCredentialId } : input;
  return Buffer.from(JSON.stringify({ type: 'keyless-anchor-' + operation + '-binding-test-v1', audience: bundle.audience,
    scope: bundle.scope, generation: bundle.generation, context,
    ...(operation === 'setup' ? { recoveryPublicKey: bundle.recoveryPublicKey } : { candidate: bundle.candidate }) }));
}
function common(policy, state, audience, bundle) {
  if (bundle.audience !== audience || bundle.scope !== state.scope || bundle.generation !== state.generation || state.phase !== 'active') throw Error('Stale scope');
  const context = bundle.context;
  p.id(context.transactionId);
  if (typeof context.nonce !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(context.nonce) || !Number.isSafeInteger(context.expiresAt) ||
      context.expiresAt <= Date.now() || context.expiresAt > Date.now() + 300000 || context.trustRevision !== state.revision || p.hash(policy.document) !== state.revision) throw Error('Expired or changed trust');
  const document = JSON.parse(policy.document);
  const application = policy.application || (document.recovery || []).find(record => record.id === policy.recoveryId);
  if (!application || ['appId','origin','desktopDeviceId'].some(field => context[field] !== application[field])) throw Error('Wrong application');
  const desktop = c.createPublicKey(policy.desktopPublicKey), jwk = policy.browserPublicKeyJwk;
  if (desktop.asymmetricKeyType !== 'ed25519' || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || 'd' in jwk) throw Error('Wrong key');
  const browserKey = c.createPublicKey({ key: jwk, format: 'jwk' });
  if (fp(browserKey) !== context.browserKeyFingerprint) throw Error('Wrong browser');
  return { document, desktop, browser: { key: browserKey, dsaEncoding: 'ieee-p1363' } };
}
function serialize(document) {
  const result = JSON.stringify(document, null, 2) + '\n';
  if (Buffer.byteLength(result) > 1048576) throw Error('Too large');
  return result;
}
function verifySetup(policy, state, audience, bundle) {
  p.exact(bundle, 'audience,scope,generation,context,recoveryPublicKey,desktopSignature,phoneSignature,browserSignature,recoverySignature,phoneBindingSignature,browserBindingSignature,desktopBindingSignature');
  p.exact(bundle.context, 'transactionId,nonce,expiresAt,appId,origin,desktopDeviceId,browserKeyFingerprint,trustRevision,recoveryRecord');
  const { document, desktop, browser } = common(policy, state, audience, bundle), context = bundle.context;
  const record = validateRecord(context.recoveryRecord);
  const previous = (document.recovery || []).find(item => item.id === policy.recoveryId);
  const target = previous?.credentialId || policy.setupCredentialId;
  const phone = document.credentials.find(item => item.credentialId === target && item.credentialId === record.credentialId && item.publicKey === record.publicKey);
  if (!phone || (document.revoked || []).some(item => item.credentialId === phone.credentialId || item.publicKey === phone.publicKey) ||
      (document.recovery || []).some(item => item.id === record.id) || ['appId','origin','desktopDeviceId'].some(field => record[field] !== context[field])) throw Error('Invalid recovery setup target');
  const phoneKey = rawKey(phone), recoveryKey = c.createPublicKey(bundle.recoveryPublicKey);
  if (recoveryKey.asymmetricKeyType !== 'ed25519' || (policy.recoveryPublicKey && fp(c.createPublicKey(policy.recoveryPublicKey)) === fp(recoveryKey))) throw Error('Fresh recovery key required');
  check(null, Buffer.from(JSON.stringify({ type: 'keyless-recovery-setup-request-v1', context })), desktop, bundle.desktopSignature);
  check(null, setup.signedBytes('phone', context), phoneKey, bundle.phoneSignature);
  check('sha256', setup.signedBytes('browser', context), browser, bundle.browserSignature);
  const bound = binding('setup', bundle);
  check(null, bound, recoveryKey, bundle.recoverySignature);
  check(null, bound, phoneKey, bundle.phoneBindingSignature);
  check('sha256', bound, browser, bundle.browserBindingSignature);
  check(null, bound, desktop, bundle.desktopBindingSignature);
  const nextDocument = serialize({ version: 1, credentials: document.credentials,
    recovery: [...(document.recovery || []).filter(item => item.credentialId !== record.credentialId), record],
    ...((document.revoked || []).length ? { revoked: document.revoked } : {}) });
  return { nextDocument, nextPolicy: { ...policy, document: nextDocument, recoveryId: record.id, recoveryPublicKey: bundle.recoveryPublicKey }, transactionId: context.transactionId };
}
function verifyAddition(policy, state, audience, bundle) {
  p.exact(bundle, 'audience,scope,generation,context,candidate,desktopSignature,phoneSignature,existingPhoneSignature,browserSignature,desktopBindingSignature,phoneBindingSignature,existingPhoneBindingSignature,browserBindingSignature');
  p.exact(bundle.context, 'transactionId,nonce,expiresAt,appId,origin,desktopDeviceId,browserKeyFingerprint,trustRevision,authorizingCredentialId');
  const { document, desktop, browser } = common(policy, state, audience, bundle), context = bundle.context;
  const candidateKey = rawKey(bundle.candidate);
  const sponsor = document.credentials.find(phone => phone.credentialId === context.authorizingCredentialId);
  if (!sponsor || (document.revoked || []).some(phone => phone.credentialId === sponsor.credentialId || phone.publicKey === sponsor.publicKey) ||
      [...document.credentials, ...(document.revoked || [])].some(phone => phone.credentialId === bundle.candidate.credentialId || phone.publicKey === bundle.candidate.publicKey)) throw Error('Invalid sponsor or candidate');
  const sponsorKey = rawKey(sponsor);
  for (const [role, key, field] of [['desktop', desktop, 'desktopSignature'], ['phone', candidateKey, 'phoneSignature'], ['existing-phone', sponsorKey, 'existingPhoneSignature']]) {
    check(null, addition.signedBytes(role, context, bundle.candidate), key, bundle[field]);
  }
  check('sha256', addition.signedBytes('browser', context, bundle.candidate), browser, bundle.browserSignature);
  const bound = binding('add-phone', bundle);
  check(null, bound, desktop, bundle.desktopBindingSignature);
  check(null, bound, candidateKey, bundle.phoneBindingSignature);
  check(null, bound, sponsorKey, bundle.existingPhoneBindingSignature);
  check('sha256', bound, browser, bundle.browserBindingSignature);
  const nextDocument = serialize({ version: 1, credentials: [...document.credentials, bundle.candidate], recovery: document.recovery || [],
    ...((document.revoked || []).length ? { revoked: document.revoked } : {}) });
  return { nextDocument, nextPolicy: { ...policy, document: nextDocument }, transactionId: context.transactionId };
}
module.exports = { verifySetup, verifyAddition, binding };
