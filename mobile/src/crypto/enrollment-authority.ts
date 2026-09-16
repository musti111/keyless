import * as SecureStore from 'expo-secure-store';
import * as Crypto from 'expo-crypto';
import { fromByteArray, toByteArray } from 'base64-js';
import { LocalEnrollmentAuthority, reviewEnrollmentRequest } from './enrollment-request';

const STORAGE_KEY = 'keyless_local_enrollment_authority_v1';
let provisioning = false;

function validate(value: LocalEnrollmentAuthority): LocalEnrollmentAuthority {
  if (!value || typeof value.publicKey !== 'string') throw Error('Invalid desktop authority');
  for (const text of [value.desktopDeviceId,value.appId,value.origin]) {
    if (typeof text !== 'string' || !text.trim() || text.length>256) throw Error('Invalid desktop authority');
  }
  const url=new URL(value.origin);
  if (url.origin!==value.origin || !['http:','https:'].includes(url.protocol)) throw Error('Invalid website origin');
  const bytes=toByteArray(value.publicKey);
  if (bytes.length!==32 || fromByteArray(bytes)!==value.publicKey) throw Error('Invalid desktop public key');
  return Object.freeze({desktopDeviceId:value.desktopDeviceId,publicKey:value.publicKey,appId:value.appId,origin:value.origin});
}

export async function desktopAuthorityFingerprint(value: LocalEnrollmentAuthority): Promise<string> {
  const authority=validate(value);
  // SHA-256 of canonical Ed25519 SPKI, matching the Windows provisioning output.
  const spki=new Uint8Array(44);
  spki.set([0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]);
  spki.set(toByteArray(authority.publicKey),12);
  const digest=await Crypto.digest(Crypto.CryptoDigestAlgorithm.SHA256,spki);
  return Array.from(new Uint8Array(digest),byte=>byte.toString(16).padStart(2,'0')).join('');
}

// Only a dedicated, explicit local setup screen may call this. The expected
// fingerprint must come from the operator's independent Windows display, never
// from the scanned payload or an API. Caller must also review app/origin/ID.
export async function provisionEnrollmentAuthority(value: LocalEnrollmentAuthority, independentlyCheckedFingerprint: string) {
  if (provisioning) throw Error('Desktop trust setup is already running');
  const authority=validate(value);
  if (!/^[a-f0-9]{64}$/.test(independentlyCheckedFingerprint)) throw Error('A verified desktop fingerprint is required');
  provisioning=true;
  try {
    if (await SecureStore.getItemAsync(STORAGE_KEY)!==null) throw Error('Desktop enrollment trust already exists');
    if (await desktopAuthorityFingerprint(authority)!==independentlyCheckedFingerprint) throw Error('Desktop fingerprint does not match');
    // Recheck after the asynchronous digest. Single-runtime lock above prevents
    // competing calls here; SecureStore does not provide cross-process CAS.
    if (await SecureStore.getItemAsync(STORAGE_KEY)!==null) throw Error('Desktop enrollment trust already exists');
    const encoded=JSON.stringify({version:1,authority,fingerprintSha256Spki:independentlyCheckedFingerprint});
    await SecureStore.setItemAsync(STORAGE_KEY,encoded,{keychainAccessible:SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY});
    if (await SecureStore.getItemAsync(STORAGE_KEY)!==encoded) throw Error('Could not confirm desktop trust was saved');
  } finally { provisioning=false; }
}

export async function loadEnrollmentAuthority(): Promise<LocalEnrollmentAuthority> {
  const encoded=await SecureStore.getItemAsync(STORAGE_KEY);
  if (!encoded) throw Error('Verify this computer on your phone before enrollment');
  const stored=JSON.parse(encoded);
  if (stored.version!==1) throw Error('Invalid saved desktop trust');
  const authority=validate(stored.authority);
  if (await desktopAuthorityFingerprint(authority)!==stored.fingerprintSha256Spki) throw Error('Saved desktop trust is inconsistent');
  return authority;
}

export async function reviewPinnedEnrollmentRequest(encoded: string) {
  // The network/QR caller has no authority parameter and cannot replace the pin.
  return reviewEnrollmentRequest(encoded,await loadEnrollmentAuthority());
}
