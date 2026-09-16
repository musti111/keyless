import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import nacl from 'tweetnacl';
import { fromByteArray, toByteArray } from 'base64-js';
import { loadEnrollmentAuthority } from './enrollment-authority';
type RecoveryRecord = Readonly<{version: number; id: string; appId: string; origin: string; desktopDeviceId: string; credentialId: string; publicKey: string; salt: string; hash: string}>;
type Context = Readonly<{transactionId: string; nonce: string; expiresAt: number; appId: string; origin: string; desktopDeviceId: string; browserKeyFingerprint: string; trustRevision: string; recoveryRecord: RecoveryRecord}>;
function decoded(value: string, size: number) {
  if (typeof value !== 'string') throw Error('Invalid encoding');
  const bytes = toByteArray(value);
  if (bytes.length !== size || fromByteArray(bytes) !== value) throw Error('Invalid encoding');
  return bytes;
}
export async function reviewRecoverySetupRequest(encoded: string) {
  if (typeof encoded !== 'string' || encoded.length > 4096) throw Error('Invalid request');
  const source = JSON.parse(encoded);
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
  const recoveryRecord: RecoveryRecord = Object.freeze({version: 1, id: record.id, appId: record.appId, origin: record.origin, desktopDeviceId: record.desktopDeviceId, credentialId: record.credentialId, publicKey: record.publicKey, salt: record.salt, hash: record.hash});
  const context: Context = Object.freeze({ transactionId: input.transactionId, nonce: input.nonce, expiresAt: input.expiresAt, appId: input.appId, origin: input.origin, desktopDeviceId: input.desktopDeviceId, browserKeyFingerprint: input.browserKeyFingerprint, trustRevision: input.trustRevision, recoveryRecord });
  let attempted = false, cancelled = false;
  const check = () => { if (cancelled || Date.now() >= context.expiresAt) throw Error('Recovery setup cancelled or expired'); };
  check();
  return { context, cancel() { cancelled = true; }, async approve() {
    let secret: Uint8Array | undefined;
    try {
      check(); if (attempted) throw Error('Start fresh setup'); attempted = true;
      const credentialId = await SecureStore.getItemAsync('keyless_credential_id');
      const publicKey = await SecureStore.getItemAsync('keyless_public_key');
      if (credentialId !== recoveryRecord.credentialId || publicKey !== recoveryRecord.publicKey) throw Error('Wrong phone');
      check();
      if (!await LocalAuthentication.hasHardwareAsync() || !await LocalAuthentication.isEnrolledAsync()) throw Error('Biometrics required');
      check();
      const result = await LocalAuthentication.authenticateAsync({ promptMessage: 'Enable offline recovery for Keyless', cancelLabel: 'Cancel', disableDeviceFallback: true, fallbackLabel: '', biometricsSecurityLevel: 'strong' });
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
      return { type: 'keyless-recovery-setup-response-v1', transactionId: context.transactionId, credentialId, signature: fromByteArray(signature) };
    } catch { throw Error('Recovery approval did not finish. Start a fresh setup.'); }
    finally { secret?.fill(0); }
  } };
}
