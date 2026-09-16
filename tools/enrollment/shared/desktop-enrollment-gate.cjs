'use strict';
const {randomInt,createPublicKey,createHash,timingSafeEqual,verify}=require('node:crypto');
const {signedBytes}=require('./enrollment-proof.cjs');
function decode(value,size){
  if(typeof value!=='string')throw Error('Invalid signature or key');
  const bytes=Buffer.from(value,'base64');
  if(bytes.length!==size||bytes.toString('base64')!==value)throw Error('Invalid signature or key');
  return bytes;
}
// Isolated logic only. startLocally must never be exposed as a browser/API operation.
// Local UI supplies confirmCandidate; transport must not accept an "approved" flag.
class DesktopEnrollmentGate {
  #config;#browser;#sign;#confirm;#now;#active=null;
  constructor({appId,origin,desktopDeviceId,registeredBrowserPublicKey,signDesktop,confirmCandidate,now=Date.now}){
    if(!appId||!desktopDeviceId||new URL(origin).origin!==origin)throw Error('Invalid local enrollment configuration');
    if(typeof signDesktop!=='function'||typeof confirmCandidate!=='function')throw Error('Local signing and confirmation callbacks required');
    const jwk=registeredBrowserPublicKey;
    if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||'d' in jwk)throw Error('Registered public browser key required');
    this.#browser=createPublicKey({key:{kty:'EC',crv:'P-256',x:jwk.x,y:jwk.y},format:'jwk'});
    this.#config={appId,origin,desktopDeviceId,browserKeyFingerprint:createHash('sha256').update(this.#browser.export({type:'spki',format:'der'})).digest('hex')};
    this.#sign=signDesktop;this.#confirm=confirmCandidate;this.#now=now;
  }
  startLocally(context){
    if(this.#active)throw Error('An enrollment ceremony already exists; cancel it locally first');
    const local={transactionId:context.transactionId,nonce:context.nonce,expiresAt:context.expiresAt,...this.#config};
    for(const field of Object.keys(this.#config))if(context[field]!==this.#config[field])throw Error('Enrollment context does not match local configuration');
    if(!Number.isSafeInteger(local.expiresAt)||local.expiresAt<=this.#now()||local.expiresAt>this.#now()+300000)throw Error('Invalid enrollment expiry');
    // Reuse the strict message-field validation without introducing a candidate.
    signedBytes('phone',local,{credentialId:'validation',publicKey:Buffer.alloc(32).toString('base64')});
    const code=String(randomInt(0,100000000)).padStart(8,'0');
    this.#active={context:Object.freeze(local),code,attempts:0,state:'waiting',abort:new AbortController()};
    // Return only to a local operator UI; never include in HTTP status or database data.
    return {code,expiresAt:local.expiresAt};
  }
  status(){
    const a=this.#active;
    if(!a)return {state:'disabled'};
    if(a.state==='waiting'&&this.#now()>=a.context.expiresAt){a.state='expired';a.code=null;}
    return {state:a.state,attemptsRemaining:Math.max(0,5-a.attempts),expiresAt:a.context.expiresAt};
  }
  requestForPhone(){
    // Available only after explicit local start. No code, cookie, private key or
    // caller-provided display name is included. This is not an enrollment grant.
    const a=this.#active;
    if(!a||this.status().state!=='waiting')throw Error('Enrollment is not available');
    const request={type:'keyless-enrollment-request-v1',context:a.context};
    const signature=this.#sign(Buffer.from(JSON.stringify(request)));
    decode(signature,64);
    return {...request,signature};
  }
  cancelLocally(){if(this.#active){this.#active.code=null;this.#active.state='cancelled';this.#active.abort.abort();}this.#active=null;}
  async submit({code,candidate,phoneSignature,browserSignature,origin}){
    const a=this.#active;
    if(!a||this.status().state!=='waiting')throw Error('Enrollment is not available');
    // One shared synchronous attempt budget, including valid-code/invalid-proof requests.
    a.attempts++;
    if(a.attempts===5)a.state='locked';
    let accepted=false;
    let clean;
    try{
      if(origin!==this.#config.origin)throw Error('Invalid request');
      if(typeof code!=='string'||!/^\d{8}$/.test(code)||!timingSafeEqual(Buffer.from(code),Buffer.from(a.code)))throw Error('Invalid request');
      clean=Object.freeze({credentialId:candidate?.credentialId,publicKey:candidate?.publicKey});
      const phone=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),decode(clean.publicKey,32)]),format:'der',type:'spki'});
      if(!verify(null,signedBytes('phone',a.context,clean),phone,decode(phoneSignature,64)))throw Error('Invalid request');
      if(!verify('sha256',signedBytes('browser',a.context,clean),{key:this.#browser,dsaEncoding:'ieee-p1363'},decode(browserSignature,64)))throw Error('Invalid request');
      accepted=true;
    }catch{throw Error('Enrollment code or proof was rejected');}
    finally{if(a.attempts===5&&!accepted)a.code=null;}
    // Consume before awaiting local approval. Further submissions cannot change the candidate.
    a.code=null;a.state='awaiting-local-approval';
    try{
      const approved=await this.#confirm(Object.freeze({credentialId:clean.credentialId,
        phonePublicKey:clean.publicKey,
        phoneFingerprintSha256:createHash('sha256').update(decode(clean.publicKey,32)).digest('hex'),
        origin:a.context.origin,appId:a.context.appId,desktopDeviceId:a.context.desktopDeviceId,
        expiresAt:a.context.expiresAt}),a.abort.signal);
      if(this.#active!==a||a.state!=='awaiting-local-approval'||approved!==true||this.#now()>=a.context.expiresAt)throw Error('Local approval cancelled or expired');
      // The signer must synchronously sign these exact bytes with the locally held desktop key.
      const signature=this.#sign(signedBytes('desktop',a.context,clean));
      decode(signature,64);
      a.state='consumed';
      return {desktopSignature:signature};
    }catch(error){a.state='cancelled';throw error;}
  }
}
module.exports={DesktopEnrollmentGate};
