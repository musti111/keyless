import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import nacl from 'tweetnacl';
import { fromByteArray, toByteArray } from 'base64-js';

export type EnrollmentContext = Readonly<{
  transactionId: string; nonce: string; expiresAt: number; appId: string;
  origin: string; desktopDeviceId: string; browserKeyFingerprint: string;
}>;

// Controller must authenticate the request and show this exact snapshot before
// invoking approve(). Parsing a QR code alone does not establish trusted context.
export function createEnrollmentApproval(input: EnrollmentContext) {
  const context = Object.freeze({transactionId:input.transactionId,nonce:input.nonce,
    expiresAt:input.expiresAt,appId:input.appId,origin:input.origin,
    desktopDeviceId:input.desktopDeviceId,browserKeyFingerprint:input.browserKeyFingerprint});
  for (const field of [context.transactionId,context.nonce,context.appId,context.desktopDeviceId]) {
    if (typeof field !== 'string' || !field.trim() || field.length > 256) throw Error('Invalid setup request');
  }
  const url = new URL(context.origin);
  if (url.origin !== context.origin || !['http:', 'https:'].includes(url.protocol) ||
      !/^[a-f0-9]{64}$/.test(context.browserKeyFingerprint) ||
      !Number.isSafeInteger(context.expiresAt) || context.expiresAt > Date.now()+300000) throw Error('Invalid setup request');
  let attempted = false, cancelled = false;
  const check = () => { if (cancelled || Date.now() >= context.expiresAt) throw Error('Setup cancelled or expired'); };
  return {
    context,
    cancel() { cancelled = true; },
    async approve() {
      let stage = 'CONTEXT';
      try {
      check();
      if (attempted) throw Error('Start a new setup request');
      attempted = true;
      // Read public identity locally. No candidate key or ID comes from a response.
      stage = 'IDENTITY_READ';
      const credentialId = await SecureStore.getItemAsync('keyless_credential_id');
      const publicKey = await SecureStore.getItemAsync('keyless_public_key');
      stage = 'IDENTITY_FORMAT';
      if (!credentialId?.trim() || credentialId.length > 256 || !publicKey) throw Error('Phone identity missing');
      const publicBytes = toByteArray(publicKey);
      if (publicBytes.length !== 32 || fromByteArray(publicBytes) !== publicKey) throw Error('Invalid phone identity');
      check();
      stage = 'BIOMETRIC_HARDWARE';
      if (!await LocalAuthentication.hasHardwareAsync()) throw Error('Biometric hardware unavailable');
      stage = 'BIOMETRIC_ENROLLMENT';
      if (!await LocalAuthentication.isEnrolledAsync()) throw Error('Biometrics not enrolled');
      check();
      stage = 'BIOMETRIC_PROMPT';
      const result = await LocalAuthentication.authenticateAsync({promptMessage:'Approve Keyless phone setup',
        cancelLabel:'Cancel',disableDeviceFallback:true,fallbackLabel:'',biometricsSecurityLevel:'strong'});
      check();
      if (!result.success) throw Error('Phone approval cancelled');
      let secret: Uint8Array | undefined;
      try {
        stage = 'PRIVATE_READ';
        const encoded = await SecureStore.getItemAsync('keyless_private_key');
        check();
        if (!encoded) throw Error('Phone identity missing');
        stage = 'PRIVATE_FORMAT';
        secret = toByteArray(encoded);
        if (secret.length !== 64 || fromByteArray(secret) !== encoded) throw Error('Invalid phone identity');
        stage = 'IDENTITY_RECHECK';
        if (await SecureStore.getItemAsync('keyless_credential_id') !== credentialId ||
            await SecureStore.getItemAsync('keyless_public_key') !== publicKey) throw Error('Phone identity changed');
        check();
        stage = 'SIGNATURE';
        const enrollment = JSON.stringify({type:'keyless-first-phone-enrollment-v1',
          ...context,credentialId,phonePublicKey:publicKey});
        const bytes = new TextEncoder().encode(JSON.stringify({type:'keyless-enrollment-phone-v1',enrollment}));
        const signature = nacl.sign.detached(bytes, secret);
        // Also catches inconsistent local public/private key material.
        if (!nacl.sign.detached.verify(bytes, signature, publicBytes)) throw Error('Phone identity mismatch');
        return {candidate:{credentialId,publicKey},phoneSignature:fromByteArray(signature)};
      } finally { secret?.fill(0); }
      } catch {
        // Only a fixed stage label leaves this function; never native errors,
        // key material, request contents or signatures.
        throw Error('KEYLESS_SETUP:' + stage);
      }
    },
  };
}
