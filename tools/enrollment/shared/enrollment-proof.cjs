'use strict';
const { createPublicKey, createHash, verify, randomBytes, randomUUID, timingSafeEqual } = require('node:crypto');

// Protocol primitives only. No routes, database access, private-key loading or pin writes.
function encoded(value, length) {
  if (typeof value !== 'string') throw Error('Invalid encoded value');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length !== length || bytes.toString('base64') !== value) throw Error('Invalid encoded value');
  return bytes;
}
function text(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 256) throw Error('Invalid enrollment field');
  return value;
}
function phoneKey(value) {
  return createPublicKey({key: Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),encoded(value,32)]),format:'der',type:'spki'});
}
function browserKey(jwk) {
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || 'd' in jwk) throw Error('A public P-256 browser key is required');
  const key = createPublicKey({key:{kty:'EC',crv:'P-256',x:jwk.x,y:jwk.y},format:'jwk'});
  return { key, fingerprint:createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex') };
}
function canonical(context, candidate) {
  if (!Number.isSafeInteger(context.expiresAt) || !/^[a-f0-9]{64}$/.test(context.browserKeyFingerprint)) throw Error('Invalid enrollment context');
  const origin=new URL(context.origin);
  if(origin.origin!==context.origin || !['http:','https:'].includes(origin.protocol))throw Error('Invalid enrollment origin');
  encoded(candidate.publicKey,32);
  return JSON.stringify({type:'keyless-first-phone-enrollment-v1',
    transactionId:text(context.transactionId),nonce:text(context.nonce),expiresAt:context.expiresAt,
    appId:text(context.appId),origin:context.origin,desktopDeviceId:text(context.desktopDeviceId),
    browserKeyFingerprint:context.browserKeyFingerprint,
    credentialId:text(candidate.credentialId),phonePublicKey:candidate.publicKey});
}
function signedBytes(role, context, candidate) {
  if(!['phone','desktop','browser'].includes(role))throw Error('Invalid signature role');
  return Buffer.from(JSON.stringify({type:'keyless-enrollment-'+role+'-v1',enrollment:canonical(context,candidate)}));
}
function equal(a,b) {
  if(typeof a!=='string'||typeof b!=='string')return false;
  const x=Buffer.from(a),y=Buffer.from(b);
  return x.length===y.length && timingSafeEqual(x,y);
}

// Construct only from protected local configuration. Provisioning must be explicit;
// do not call open() from an unauthenticated HTTP endpoint.
class EnrollmentVerifier {
  #authority; #pending=new Map(); #busy=false; #finished=false; #hasIdentity; #persist; #now;
  constructor({authority,hasIdentity,persist,now=Date.now}) {
    if(authority.version!==1 || authority.purpose!=='keyless-local-first-phone-enrollment-v1')throw Error('Invalid authority');
    if(typeof authority.publicKey!=='string'||!authority.publicKey.startsWith('-----BEGIN PUBLIC KEY-----'))throw Error('Public authority key required');
    const key=createPublicKey(authority.publicKey);
    if(key.asymmetricKeyType!=='ed25519')throw Error('Invalid authority key');
    const fingerprint=createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex');
    if(fingerprint!==authority.publicKeyFingerprintSha256Spki)throw Error('Authority fingerprint mismatch');
    text(authority.desktopDeviceId);text(authority.appId);
    if(new URL(authority.origin).origin!==authority.origin)throw Error('Invalid origin');
    if(typeof hasIdentity!=='function'||typeof persist!=='function')throw Error('Local trust callbacks required');
    this.#authority={key,appId:authority.appId,origin:authority.origin,desktopDeviceId:authority.desktopDeviceId};
    this.#hasIdentity=hasIdentity;this.#persist=persist;this.#now=now;
  }
  open(jwk) {
    if(this.#busy||this.#finished||this.#hasIdentity())throw Error('First-phone enrollment is unavailable');
    const browser=browserKey(jwk);
    const context=Object.freeze({transactionId:randomUUID(),nonce:randomBytes(32).toString('base64url'),
      expiresAt:this.#now()+300000,appId:this.#authority.appId,origin:this.#authority.origin,
      desktopDeviceId:this.#authority.desktopDeviceId,browserKeyFingerprint:browser.fingerprint});
    // At most one locally initiated ceremony. Starting again invalidates the old one.
    this.#pending.clear();
    const cookie=randomBytes(32).toString('base64url');
    this.#pending.set(context.transactionId,{context,browser:browser.key,cookie});
    // The route adapter must set cookie as HttpOnly/SameSite=Strict, never put it in the QR.
    return {context,cookie};
  }
  cancel(transactionId) {this.#pending.delete(transactionId);}
  async redeem({transactionId,candidate,phoneSignature,desktopSignature,browserSignature,cookie,origin}) {
    const pending=this.#pending.get(transactionId);
    if(!pending || this.#busy || this.#finished || this.#hasIdentity())throw Error('Enrollment unavailable or already used');
    if(this.#now()>=pending.context.expiresAt){this.#pending.delete(transactionId);throw Error('Enrollment expired');}
    if(origin!==this.#authority.origin || !equal(cookie,pending.cookie))throw Error('Original enrollment browser required');
    // Reconstruct all context from local state. Never accept challenge/key authority from a response.
    const cleanCandidate=Object.freeze({credentialId:text(candidate?.credentialId),publicKey:candidate?.publicKey});
    if(!verify(null,signedBytes('phone',pending.context,cleanCandidate),phoneKey(cleanCandidate.publicKey),encoded(phoneSignature,64)))throw Error('Invalid phone enrollment signature');
    if(!verify(null,signedBytes('desktop',pending.context,cleanCandidate),this.#authority.key,encoded(desktopSignature,64)))throw Error('Invalid desktop enrollment signature');
    if(!verify('sha256',signedBytes('browser',pending.context,cleanCandidate),{key:pending.browser,dsaEncoding:'ieee-p1363'},encoded(browserSignature,64)))throw Error('Invalid browser enrollment signature');
    // Consume synchronously before persistence: duplicates cannot race through an await.
    this.#pending.delete(transactionId);this.#busy=true;
    try {
      // Production adapter must atomically refuse an existing enrollment and safely persist.
      await this.#persist(cleanCandidate);
      this.#finished=true;
      return {status:'enrolled',credentialId:cleanCandidate.credentialId};
    } finally {this.#busy=false;}
  }
}
module.exports={EnrollmentVerifier,canonical,signedBytes};
