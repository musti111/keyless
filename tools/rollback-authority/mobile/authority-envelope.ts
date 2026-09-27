// Test-only request envelope. Expected scope must come from trusted configuration.
import nacl from 'tweetnacl';
import { fromByteArray, toByteArray } from 'base64-js';
import { loadEnrollmentAuthority } from './enrollment-authority';
export type ExpectedAuthority = Readonly<{audience: string; scope: string}>;
function decode(value: string, length: number) {
  if (typeof value !== 'string') throw Error('Invalid encoding');
  const bytes = toByteArray(value);
  if (bytes.length !== length || fromByteArray(bytes) !== value) throw Error('Invalid encoding');
  return bytes;
}
export async function reviewFixtureEnvelope(encoded: string, expected: ExpectedAuthority, operation: 'recovery' | 'add-phone') {
  if (typeof encoded !== 'string' || encoded.length > 8192) throw Error('Invalid request');
  const envelope = JSON.parse(encoded);
  const fields = operation === 'recovery' ? 'audience,desktopBindingSignature,generation,nextRecoveryPublicKey,request,scope,type' : 'audience,desktopBindingSignature,generation,request,scope,type';
  if (!envelope || Object.keys(envelope).sort().join(',') !== fields || envelope.type !== 'keyless-anchor-mobile-' + operation + '-test-v1') throw Error('Wrong request type');
  if (!expected || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(expected.scope) || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(expected.audience) ||
      envelope.scope !== expected.scope || envelope.audience !== expected.audience || !Number.isSafeInteger(envelope.generation) || envelope.generation < 0 || envelope.generation >= Number.MAX_SAFE_INTEGER) throw Error('Wrong authority scope');
  if (operation === 'recovery') {
    if (typeof envelope.nextRecoveryPublicKey !== 'string' || envelope.nextRecoveryPublicKey.length > 160) throw Error('Invalid recovery key');
    const pem = envelope.nextRecoveryPublicKey.match(/^-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)\n-----END PUBLIC KEY-----\n$/);
    if (!pem) throw Error('Invalid recovery key');
    const der = decode(pem[1].replace(/\n/g, ''), 44), prefix = [48,42,48,5,6,3,43,101,112,3,33,0];
    if (!prefix.every((value, index) => der[index] === value)) throw Error('Invalid recovery key');
  }
  const request = envelope.request;
  if (!request?.context) throw Error('Missing request');
  const authority = await loadEnrollmentAuthority();
  if (request.context.appId !== authority.appId || request.context.origin !== authority.origin || request.context.desktopDeviceId !== authority.desktopDeviceId) throw Error('Wrong computer');
  const input = request.context;
  const context = operation === 'add-phone' ? { transactionId: input.transactionId, nonce: input.nonce, expiresAt: input.expiresAt,
    appId: input.appId, origin: input.origin, desktopDeviceId: input.desktopDeviceId, browserKeyFingerprint: input.browserKeyFingerprint,
    trustRevision: input.trustRevision, authorizingCredentialId: input.authorizingCredentialId } : input;
  const bytes = new TextEncoder().encode(JSON.stringify({ type: 'keyless-anchor-' + operation + '-binding-test-v1', audience: envelope.audience, scope: envelope.scope,
    generation: envelope.generation, context,
    ...(operation === 'recovery' ? { nextRecoveryPublicKey: envelope.nextRecoveryPublicKey } : { candidate: request.candidate }) }));
  if (!nacl.sign.detached.verify(bytes, decode(envelope.desktopBindingSignature, 64), decode(authority.publicKey, 32))) throw Error('Unverified authority binding');
  return { request, bindingBytes: bytes, authorityScope: Object.freeze({ audience: envelope.audience as string, scope: envelope.scope as string, generation: envelope.generation as number }) };
}
