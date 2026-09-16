'use strict';
const {createPublicKey,createHash,verify,randomBytes,randomUUID,timingSafeEqual}=require('node:crypto');
function text(value){if(typeof value!=='string'||!value.trim()||value.length>256)throw Error('Invalid addition field');return value;}
function decode(value,size){if(typeof value!=='string')throw Error('Invalid encoding');const bytes=Buffer.from(value,'base64');if(bytes.length!==size||bytes.toString('base64')!==value)throw Error('Invalid encoding');return bytes;}
function phoneKey(value){return createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),decode(value,32)]),format:'der',type:'spki'});}
function digest(key){return createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');}
function equal(a,b){if(typeof a!=='string'||typeof b!=='string')return false;const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y);}
function canonical(context,candidate){
 if(!Number.isSafeInteger(context.expiresAt)||!/^[a-f0-9]{64}$/.test(context.trustRevision)||!/^[a-f0-9]{64}$/.test(context.browserKeyFingerprint))throw Error('Invalid addition context');
 const url=new URL(context.origin);if(url.origin!==context.origin||!['https:','http:'].includes(url.protocol))throw Error('Invalid origin');
 decode(candidate.publicKey,32);
 return JSON.stringify({type:'keyless-add-phone-v1',transactionId:text(context.transactionId),nonce:text(context.nonce),expiresAt:context.expiresAt,
  appId:text(context.appId),origin:context.origin,desktopDeviceId:text(context.desktopDeviceId),browserKeyFingerprint:context.browserKeyFingerprint,
  trustRevision:context.trustRevision,authorizingCredentialId:text(context.authorizingCredentialId),credentialId:text(candidate.credentialId),phonePublicKey:candidate.publicKey});
}
function signedBytes(role,context,candidate){
 if(!['phone','existing-phone','browser','desktop'].includes(role))throw Error('Invalid addition role');
 return Buffer.from(JSON.stringify({type:'keyless-add-phone-'+role+'-v1',addition:canonical(context,candidate)}));
}

// Isolated protocol. Authority, registered browser and store come only from
// protected local configuration. Never expose openLocally as an HTTP endpoint.
class AdditionalPhoneVerifier {
 #authority;#browser;#snapshot;#append;#now;#pending;#finished=false;#busy=false;
 constructor({authority,registeredBrowserPublicKey,snapshot,append,now=Date.now}){
  // A first-phone authority is deliberately insufficient for this operation.
  if(authority?.version!==1||authority.purpose!=='keyless-local-add-phone-enrollment-v1'||typeof authority.publicKey!=='string'||!authority.publicKey.startsWith('-----BEGIN PUBLIC KEY-----'))throw Error('Explicit additional-phone authority required');
  const key=createPublicKey(authority.publicKey);
  if(key.asymmetricKeyType!=='ed25519'||digest(key)!==authority.publicKeyFingerprintSha256Spki)throw Error('Invalid local authority');
  text(authority.appId);text(authority.desktopDeviceId);
  const origin=new URL(authority.origin);if(origin.origin!==authority.origin||!['http:','https:'].includes(origin.protocol))throw Error('Invalid local origin');
  const jwk=registeredBrowserPublicKey;
  if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||'d' in jwk)throw Error('Registered browser public key required');
  this.#browser=createPublicKey({key:{kty:'EC',crv:'P-256',x:jwk.x,y:jwk.y},format:'jwk'});
  if(typeof snapshot!=='function'||typeof append!=='function')throw Error('Protected local store required');
  this.#authority={key,appId:authority.appId,origin:authority.origin,desktopDeviceId:authority.desktopDeviceId};
  this.#snapshot=snapshot;this.#append=append;this.#now=now;
 }
 openLocally(authorizingCredentialId){
  if(this.#finished||this.#busy)throw Error('Addition unavailable');
  const snapshot=this.#snapshot();
  if(!snapshot||!/^[a-f0-9]{64}$/.test(snapshot.revision)||!Array.isArray(snapshot.credentials)||!snapshot.credentials.length)throw Error('Existing trust required');
  const credentials=snapshot.credentials.map(entry=>Object.freeze({credentialId:text(entry.credentialId),publicKey:entry.publicKey}));
  const ids=new Set(),keys=new Set();for(const entry of credentials){phoneKey(entry.publicKey);if(ids.has(entry.credentialId)||keys.has(entry.publicKey))throw Error('Ambiguous trust');ids.add(entry.credentialId);keys.add(entry.publicKey);}
  const sponsor=credentials.find(entry=>entry.credentialId===authorizingCredentialId);if(!sponsor)throw Error('An existing trusted phone must authorize addition');
  const context=Object.freeze({transactionId:randomUUID(),nonce:randomBytes(32).toString('base64url'),expiresAt:this.#now()+300000,
   appId:this.#authority.appId,origin:this.#authority.origin,desktopDeviceId:this.#authority.desktopDeviceId,browserKeyFingerprint:digest(this.#browser),
   trustRevision:snapshot.revision,authorizingCredentialId:sponsor.credentialId});
  const cookie=randomBytes(32).toString('base64url');
  this.#pending={context,cookie,credentials,sponsor:phoneKey(sponsor.publicKey)};
  return {context,cookie};
 }
 cancel(){this.#pending=undefined;}
 redeem({transactionId,cookie,origin,candidate,phoneSignature,existingPhoneSignature,browserSignature,desktopSignature}){
  const pending=this.#pending;
  if(!pending||this.#busy||this.#finished||transactionId!==pending.context.transactionId)throw Error('Addition unavailable');
  if(this.#now()>=pending.context.expiresAt){this.cancel();throw Error('Addition expired');}
  if(origin!==this.#authority.origin||!equal(cookie,pending.cookie))throw Error('Original browser required');
  const clean=Object.freeze({credentialId:text(candidate?.credentialId),publicKey:candidate?.publicKey});
  if(pending.credentials.some(entry=>entry.credentialId===clean.credentialId||entry.publicKey===clean.publicKey))throw Error('Candidate is already trusted or conflicts');
  const context=pending.context;
  if(!verify(null,signedBytes('phone',context,clean),phoneKey(clean.publicKey),decode(phoneSignature,64)))throw Error('Invalid new phone approval');
  if(!verify(null,signedBytes('existing-phone',context,clean),pending.sponsor,decode(existingPhoneSignature,64)))throw Error('Invalid existing phone approval');
  if(!verify('sha256',signedBytes('browser',context,clean),{key:this.#browser,dsaEncoding:'ieee-p1363'},decode(browserSignature,64)))throw Error('Invalid browser approval');
  if(!verify(null,signedBytes('desktop',context,clean),this.#authority.key,decode(desktopSignature,64)))throw Error('Invalid desktop approval');
  if(this.#snapshot().revision!==context.trustRevision){this.cancel();throw Error('Trust changed; fresh approvals required');}
  if(this.#now()>=context.expiresAt){this.cancel();throw Error('Addition expired');}
  // Synchronous store is intentional: no expiry/cancellation gap between the
  // final checks and the locked revision-checked append. No async adapter.
  this.#pending=undefined;this.#busy=true;
  try{
   const result=this.#append(clean,context.trustRevision);
   if(!result||typeof result.then==='function'||result.status!=='added'||result.credentialId!==clean.credentialId)throw Error('Addition persistence was not confirmed');
   this.#finished=true;return result;
  }finally{this.#busy=false;}
 }
}
module.exports={AdditionalPhoneVerifier,canonical,signedBytes};
