'use strict';
const c = require('node:crypto');
const p = require('./protocol.cjs');
const { check, fp } = require('./recovery-verifier.cjs');
const bytes = (role, context) => Buffer.from(JSON.stringify({ type: 'keyless-phone-revocation-' + role + '-v1', context }));
const binding = bundle => Buffer.from(JSON.stringify({ type: 'keyless-anchor-revocation-binding-test-v1', audience: bundle.audience, scope: bundle.scope, generation: bundle.generation, context: bundle.context }));
function verifyRevocation(policy, state, audience, bundle) {
  p.exact(bundle, 'audience,scope,generation,context,desktopSignature,browserSignature,recoverySignature,browserBindingSignature');
  if (bundle.audience !== audience || bundle.scope !== state.scope || bundle.generation !== state.generation || state.phase !== 'active') throw Error('Stale scope');
  const context = bundle.context;
  p.exact(context, 'operation,transactionId,nonce,expiresAt,appId,origin,desktopDeviceId,browserKeyFingerprint,trustRevision,recoveryId,oldCredentialId');
  p.id(context.transactionId);
  if (context.operation !== 'revoke' || typeof context.nonce !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(context.nonce) ||
      !Number.isSafeInteger(context.expiresAt) || context.expiresAt <= Date.now() || context.expiresAt > Date.now() + 300000 ||
      context.trustRevision !== state.revision || p.hash(policy.document) !== state.revision) throw Error('Expired or wrong revision');
  const document = JSON.parse(policy.document), old = document.recovery.find(record => record.id === context.recoveryId);
  if (!old || old.id !== policy.recoveryId || old.credentialId !== context.oldCredentialId ||
      ['appId','origin','desktopDeviceId'].some(field => context[field] !== old[field]) ||
      !document.credentials.some(phone => phone.credentialId === old.credentialId && phone.publicKey === old.publicKey) ||
      (document.revoked || []).some(phone => phone.credentialId === old.credentialId || phone.publicKey === old.publicKey)) throw Error('No active recoverable target');
  const desktop = c.createPublicKey(policy.desktopPublicKey), recovery = c.createPublicKey(policy.recoveryPublicKey);
  const jwk = policy.browserPublicKeyJwk;
  if (desktop.asymmetricKeyType !== 'ed25519' || recovery.asymmetricKeyType !== 'ed25519' || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || 'd' in jwk) throw Error('Wrong key');
  const browser = c.createPublicKey({ key: jwk, format: 'jwk' });
  if (fp(browser) !== context.browserKeyFingerprint) throw Error('Wrong browser');
  const browserOptions = { key: browser, dsaEncoding: 'ieee-p1363' };
  check(null, bytes('desktop', context), desktop, bundle.desktopSignature);
  check('sha256', bytes('browser', context), browserOptions, bundle.browserSignature);
  check(null, binding(bundle), recovery, bundle.recoverySignature);
  check('sha256', binding(bundle), browserOptions, bundle.browserBindingSignature);
  const nextDocument = JSON.stringify({ version: 1, credentials: document.credentials, recovery: document.recovery,
    revoked: [...(document.revoked || []), { credentialId: old.credentialId, publicKey: old.publicKey }] }, null, 2) + '\n';
  if (Buffer.byteLength(nextDocument) > 1048576) throw Error('Document too large');
  // Revoking the last phone preserves recovery authorization for replacement.
  return { nextDocument, nextPolicy: { ...policy, document: nextDocument }, transactionId: context.transactionId };
}
module.exports = { verifyRevocation, bytes, binding };
