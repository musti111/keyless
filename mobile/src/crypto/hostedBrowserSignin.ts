import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import * as Crypto from 'expo-crypto';
import nacl from 'tweetnacl';
import { fromByteArray, toByteArray } from 'base64-js';

// Public pins from the independently checked disposable deployment, not a QR.
const ENDPOINT = 'https://keyless-authority-test.onrender.com/browser-test';
const AUDIENCE = 'fixture:a09b0e2b-e04f-4ccb-a206-3803b9737a39';
const SCOPE = 'fixture:fab35dd0-7321-46e5-8b0e-f3ebb103faf1';
const SERVER_KEY = 'Q4YSGEjzxl74/OjjRbcezhP4S2J4H9TNncjxZPcXhFU=';
function exact(value: any, keys: string) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).sort().join(',') !== keys.split(',').sort().join(',')) throw Error('Invalid response');
}
function decoded(value: string, size: number) {
  if (typeof value !== 'string') throw Error('Missing key');
  const result = toByteArray(value);
  if (result.length !== size || fromByteArray(result) !== value) throw Error('Invalid encoding');
  return result;
}
function unseal(envelope: any) {
  exact(envelope, 'payload,signature');
  if (typeof envelope.payload !== 'string' || envelope.payload.length > 4096 || !nacl.sign.detached.verify(new TextEncoder().encode(envelope.payload), decoded(envelope.signature,64), decoded(SERVER_KEY,32))) throw Error('Unverified server');
  return JSON.parse(envelope.payload);
}
async function post(route: string, body: unknown, signal: AbortSignal) {
  const url = ENDPOINT + route;
  const response = await fetch(url, { method:'POST', credentials:'omit', redirect:'error', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body), signal });
  if (signal.aborted || response.status !== 200 || response.url !== url || response.headers.get('content-type')?.split(';')[0].trim() !== 'application/json') throw Error('Test endpoint unavailable');
  const length = response.headers.get('content-length');
  if (length !== null && (!/^\d+$/.test(length) || Number(length)>8192)) throw Error('Oversized response');
  const text = await response.text();
  if (signal.aborted || text.length>8192) throw Error('Cancelled or oversized response');
  return JSON.parse(text);
}
export async function runHostedBrowserSignin(code: string, signal: AbortSignal): Promise<void> {
  let secret: Uint8Array | undefined;
  let expiresAt = Date.now()+60000;
  const check = () => { if (signal.aborted || Date.now()>=expiresAt) throw Error('Cancelled or expired'); };
  try {
    if(!/^[a-f0-9]{16}$/.test(code))throw Error('Enter the 16-character browser code');
    check();
    const credentialId = await SecureStore.getItemAsync('keyless_credential_id');
    const publicKey = await SecureStore.getItemAsync('keyless_public_key');
    if (!credentialId || !publicKey) throw Error('Existing identity required');
    decoded(publicKey,32);check();
    const clientNonce = Array.from(Crypto.getRandomBytes(32), byte=>byte.toString(16).padStart(2,'0')).join('');
    const envelope = await post('/challenge',{publicKey,clientNonce,code},signal), challenge = unseal(envelope);
    exact(challenge,'type,purpose,audience,scope,endpoint,challengeId,clientNonce,publicKey,code,browserBinding,expiresAt');
    if (challenge.code!==code || typeof challenge.browserBinding!=='string' || !/^[a-f0-9]{64}$/.test(challenge.browserBinding) || challenge.type!=='keyless-browser-test-challenge-v1' || challenge.purpose!=='disposable-browser-signin' || challenge.audience!==AUDIENCE || challenge.scope!==SCOPE || challenge.endpoint!==ENDPOINT || challenge.clientNonce!==clientNonce || challenge.publicKey!==publicKey || typeof challenge.challengeId!=='string' || !/^[a-f0-9-]{36}$/.test(challenge.challengeId) || !Number.isSafeInteger(challenge.expiresAt) || challenge.expiresAt>Date.now()+65000) throw Error('Wrong challenge');
    // Permit at most five seconds of server clock lead. The original local
    // 60-second deadline still caps approval time; the server also enforces expiry.
    expiresAt=Math.min(expiresAt,challenge.expiresAt);check();
    if (!await LocalAuthentication.hasHardwareAsync() || !await LocalAuthentication.isEnrolledAsync()) throw Error('Biometrics required');
    check();
    const result=await LocalAuthentication.authenticateAsync({promptMessage:'Approve disposable browser sign-in',cancelLabel:'Cancel',disableDeviceFallback:true,fallbackLabel:'',biometricsSecurityLevel:'strong'});
    check();if(!result.success)throw Error('Approval cancelled');
    const encodedSecret=await SecureStore.getItemAsync('keyless_private_key');
    check();if(!encodedSecret)throw Error('Missing identity');secret=decoded(encodedSecret,64);
    if(await SecureStore.getItemAsync('keyless_credential_id')!==credentialId || await SecureStore.getItemAsync('keyless_public_key')!==publicKey)throw Error('Identity changed');
    check();
    const bytes=new TextEncoder().encode(JSON.stringify({type:'keyless-browser-test-approval-v1',challenge:envelope.payload}));
    const signature=nacl.sign.detached(bytes,secret);
    if(!nacl.sign.detached.verify(bytes,signature,decoded(publicKey,32)))throw Error('Identity mismatch');
    secret.fill(0);secret=undefined;
    check();
    const receipt=unseal(await post('/approve',{challengeId:challenge.challengeId,signature:fromByteArray(signature)},signal));
    exact(receipt,'type,purpose,audience,scope,challengeHash,clientNonce,publicKey,verifiedAt');
    const digest=await Crypto.digest(Crypto.CryptoDigestAlgorithm.SHA256,new TextEncoder().encode(envelope.payload));
    const hash=Array.from(new Uint8Array(digest),byte=>byte.toString(16).padStart(2,'0')).join('');
    check();
    if(receipt.type!=='keyless-browser-test-receipt-v1'||receipt.purpose!=='disposable-browser-signin'||receipt.audience!==AUDIENCE||receipt.scope!==SCOPE||receipt.challengeHash!==hash||receipt.clientNonce!==clientNonce||receipt.publicKey!==publicKey||!Number.isSafeInteger(receipt.verifiedAt)||Math.abs(Date.now()-receipt.verifiedAt)>30000)throw Error('Unrelated confirmation');
  } finally { secret?.fill(0); }
}
