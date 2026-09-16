import nacl from 'tweetnacl';
import { fromByteArray, toByteArray } from 'base64-js';
import { createEnrollmentApproval, EnrollmentContext } from './enrollment';

export type LocalEnrollmentAuthority = Readonly<{
  desktopDeviceId: string;
  publicKey: string; // Raw Ed25519, canonical base64, provisioned independently.
  appId: string;
  origin: string;
}>;

// Never obtain authority from the QR, this response, or a database lookup.
// A future local pin store must supply it after explicit out-of-band verification.
export function reviewEnrollmentRequest(encoded: string, authority: LocalEnrollmentAuthority) {
  if (typeof encoded !== 'string' || encoded.length > 4096 || !authority) throw Error('Invalid setup request');
  const request = JSON.parse(encoded);
  if (!request || request.type !== 'keyless-enrollment-request-v1' ||
      Object.keys(request).sort().join(',') !== 'context,signature,type') throw Error('Invalid setup request');
  const source = request.context;
  if (!source || Object.keys(source).sort().join(',') !==
      'appId,browserKeyFingerprint,desktopDeviceId,expiresAt,nonce,origin,transactionId') throw Error('Invalid setup context');
  const context: EnrollmentContext = {transactionId:source.transactionId,nonce:source.nonce,
    expiresAt:source.expiresAt,appId:source.appId,origin:source.origin,
    desktopDeviceId:source.desktopDeviceId,browserKeyFingerprint:source.browserKeyFingerprint};
  if (context.desktopDeviceId !== authority.desktopDeviceId || context.appId !== authority.appId ||
      context.origin !== authority.origin) throw Error('Setup does not match the trusted computer and website');
  function decode(value: string, length: number) {
    if (typeof value !== 'string') throw Error('Invalid setup signature');
    const bytes = toByteArray(value);
    if (bytes.length !== length || fromByteArray(bytes) !== value) throw Error('Invalid setup signature');
    return bytes;
  }
  const message = new TextEncoder().encode(JSON.stringify({type:'keyless-enrollment-request-v1',context}));
  if (!nacl.sign.detached.verify(message, decode(request.signature,64), decode(authority.publicKey,32))) {
    throw Error('Setup signature does not match the trusted computer');
  }
  if (Date.now() >= context.expiresAt) throw Error('Setup expired');
  const approval = createEnrollmentApproval(context);
  return {
    // Display exactly the values checked above; network-provided names are not trusted.
    request: Object.freeze({...approval.context,appName:context.appId,computerName:context.desktopDeviceId}),
    approve: approval.approve,
    cancel: approval.cancel,
  };
}
