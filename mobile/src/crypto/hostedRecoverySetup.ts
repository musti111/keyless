// Disposable hosted recovery only. Public desktop and account pins verified during preparation.
import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import nacl from 'tweetnacl';
import { fromByteArray, toByteArray } from 'base64-js';
const loadEnrollmentAuthority = async () => ({"appId":"fixture-browser-signin","origin":"https://keyless-authority-test.onrender.com","desktopDeviceId":"fixture-computer","publicKey":"t/1hSBUQPi9qL1k5KG2gNgocsZL/GgSdwMeJu6uf4dY="});
type RecoveryRecord = Readonly<{version: number; id: string; appId: string; origin: string; desktopDeviceId: string; credentialId: string; publicKey: string; salt: string; hash: string}>;
type Context = Readonly<{transactionId: string; nonce: string; expiresAt: number; appId: string; origin: string; desktopDeviceId: string; browserKeyFingerprint: string; trustRevision: string; recoveryRecord: RecoveryRecord}>;
function decoded(value: string, size: number) {
  if (typeof value !== 'string') throw Error('Invalid encoding');
  const bytes = toByteArray(value);
  if (bytes.length !== size || fromByteArray(bytes) !== value) throw Error('Invalid encoding');
  return bytes;
}
export async function reviewHostedRecoverySetup(encoded: string) {
  const expected = {"audience":"fixture:a09b0e2b-e04f-4ccb-a206-3803b9737a39","scope":"fixture:fab35dd0-7321-46e5-8b0e-f3ebb103faf1"};
  if (typeof encoded !== 'string' || encoded.length > 8192) throw Error('Invalid request');
  const envelope = JSON.parse(encoded);
  if (!envelope || Object.keys(envelope).sort().join(',') !== 'audience,desktopBindingSignature,generation,recoveryPublicKey,request,scope,type' || envelope.type !== 'keyless-anchor-mobile-setup-test-v1') throw Error('Invalid test request');
  if (!expected || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(expected.scope) || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(expected.audience) || envelope.scope !== expected.scope || envelope.audience !== expected.audience || !Number.isSafeInteger(envelope.generation) || envelope.generation < 0 || envelope.generation >= Number.MAX_SAFE_INTEGER) throw Error('Wrong authority scope');
  if (typeof envelope.recoveryPublicKey !== 'string' || envelope.recoveryPublicKey.length > 160) throw Error('Invalid recovery key');
  const pem = envelope.recoveryPublicKey.match(/^-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)\n-----END PUBLIC KEY-----\n$/);
  if (!pem) throw Error('Invalid recovery key');
  const der = decoded(pem[1].replace(/\n/g, ''), 44);
  const prefix = [48,42,48,5,6,3,43,101,112,3,33,0];
  if (!prefix.every((value, index) => der[index] === value)) throw Error('Invalid recovery key');
  const source = envelope.request;
  if (!source || source.type !== 'keyless-recovery-setup-request-v1' || Object.keys(source).sort().join(',') !== 'context,signature,type') throw Error('Invalid recovery request');
  const input = source.context, record = input?.recoveryRecord;
  if (!input || Object.keys(input).sort().join(',') !== 'appId,browserKeyFingerprint,desktopDeviceId,expiresAt,nonce,origin,recoveryRecord,transactionId,trustRevision' || !record || Object.keys(record).sort().join(',') !== 'appId,credentialId,desktopDeviceId,hash,id,origin,publicKey,salt,version' || record.version !== 1) throw Error('Invalid recovery context');
  for (const value of [input.transactionId, input.nonce, input.appId, input.origin, input.desktopDeviceId, record.id, record.appId, record.origin, record.desktopDeviceId, record.credentialId]) {
    if (typeof value !== 'string' || !value.trim() || value.length > 256) throw Error('Invalid recovery field');
  }
  for (const digest of [input.browserKeyFingerprint, input.trustRevision, record.salt, record.hash]) {
    if (typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest)) throw Error('Invalid recovery verifier');
  }
  decoded(record.publicKey, 32);
  if (!Number.isSafeInteger(input.expiresAt) || input.expiresAt <= Date.now() || input.expiresAt > Date.now() + 300000 || ['appId', 'origin', 'desktopDeviceId'].some(field => input[field] !== record[field])) throw Error('Invalid recovery scope');
  const authority = await loadEnrollmentAuthority();
  if (authority.appId !== input.appId || authority.origin !== input.origin || authority.desktopDeviceId !== input.desktopDeviceId) throw Error('Wrong computer');
  const requestBytes = new TextEncoder().encode(JSON.stringify({ type: source.type, context: source.context }));
  if (!nacl.sign.detached.verify(requestBytes, decoded(source.signature, 64), decoded(authority.publicKey, 32))) throw Error('Unverified recovery request');
  const bindingText = JSON.stringify({ type: 'keyless-anchor-setup-binding-test-v1', audience: envelope.audience, scope: envelope.scope, generation: envelope.generation, context: source.context, recoveryPublicKey: envelope.recoveryPublicKey });
  const bindingBytes = new TextEncoder().encode(bindingText);
  if (!nacl.sign.detached.verify(bindingBytes, decoded(envelope.desktopBindingSignature, 64), decoded(authority.publicKey, 32))) throw Error('Unverified authority binding');
  const recoveryRecord: RecoveryRecord = Object.freeze({version: 1, id: record.id, appId: record.appId, origin: record.origin, desktopDeviceId: record.desktopDeviceId, credentialId: record.credentialId, publicKey: record.publicKey, salt: record.salt, hash: record.hash});
  const context: Context = Object.freeze({ transactionId: input.transactionId, nonce: input.nonce, expiresAt: input.expiresAt, appId: input.appId, origin: input.origin, desktopDeviceId: input.desktopDeviceId, browserKeyFingerprint: input.browserKeyFingerprint, trustRevision: input.trustRevision, recoveryRecord });
  let attempted = false, cancelled = false;
  const check = () => { if (cancelled || Date.now() >= context.expiresAt) throw Error('Recovery setup cancelled or expired'); };
  check();
  return { context, authorityScope: Object.freeze({audience: envelope.audience as string, scope: envelope.scope as string, generation: envelope.generation as number}), cancel() { cancelled = true; }, async approve() {
    let secret: Uint8Array | undefined;
    try {
      check(); if (attempted) throw Error('Start fresh setup'); attempted = true;
      const credentialId = await SecureStore.getItemAsync('keyless_credential_id');
      const publicKey = await SecureStore.getItemAsync('keyless_public_key');
      if (!credentialId || recoveryRecord.credentialId !== 'fixture-physical-phone' || publicKey !== recoveryRecord.publicKey) throw Error('Wrong phone');
      check();
      if (!await LocalAuthentication.hasHardwareAsync() || !await LocalAuthentication.isEnrolledAsync()) throw Error('Biometrics required');
      check();
      const result = await LocalAuthentication.authenticateAsync({ promptMessage: 'Enable recovery for disposable test account', cancelLabel: 'Cancel', disableDeviceFallback: true, fallbackLabel: '', biometricsSecurityLevel: 'strong' });
      check(); if (!result.success) throw Error('Approval cancelled');
      const encodedSecret = await SecureStore.getItemAsync('keyless_private_key');
      check(); if (!encodedSecret) throw Error('Phone identity missing');
      secret = decoded(encodedSecret, 64);
      if (await SecureStore.getItemAsync('keyless_credential_id') !== credentialId || await SecureStore.getItemAsync('keyless_public_key') !== publicKey) throw Error('Phone identity changed');
      check();
      const setup = JSON.stringify({ type: 'keyless-enable-recovery-v1', ...context });
      const bytes = new TextEncoder().encode(JSON.stringify({ type: 'keyless-recovery-setup-phone-v1', setup }));
      const signature = nacl.sign.detached(bytes, secret);
      if (!nacl.sign.detached.verify(bytes, signature, decoded(publicKey!, 32))) throw Error('Phone identity mismatch');
      const bindingSignature = nacl.sign.detached(bindingBytes, secret);
      if (!nacl.sign.detached.verify(bindingBytes, bindingSignature, decoded(publicKey!, 32))) throw Error('Phone identity mismatch');
      return { type: 'keyless-anchor-mobile-setup-response-test-v1', transactionId: context.transactionId, credentialId: recoveryRecord.credentialId, signature: fromByteArray(signature), phoneBindingSignature: fromByteArray(bindingSignature) };
    } catch { throw Error('Recovery approval did not finish. Start a fresh setup.'); }
    finally { secret?.fill(0); }
  } };
}
