'use strict';
const assert=require('node:assert/strict');
const {generateKeyPairSync,createHash,sign}=require('node:crypto');
const {EnrollmentVerifier,signedBytes}=require('../shared/enrollment-proof.cjs');
const desktop=generateKeyPairSync('ed25519'),phone=generateKeyPairSync('ed25519'),attacker=generateKeyPairSync('ed25519');
const browser=generateKeyPairSync('ec',{namedCurve:'P-256'});
const publicPhone=pair=>Buffer.from(pair.publicKey.export({format:'jwk'}).x,'base64url').toString('base64');
const authority={version:1,purpose:'keyless-local-first-phone-enrollment-v1',appId:'web-demo',origin:'http://localhost:4000',desktopDeviceId:'desktop-fixture',
 publicKey:desktop.publicKey.export({format:'pem',type:'spki'}),publicKeyFingerprintSha256Spki:createHash('sha256').update(desktop.publicKey.export({format:'der',type:'spki'})).digest('hex')};
function fixture(extra={}) {
 let clock=1000,writes=0,exists=false;
 const verifier=new EnrollmentVerifier({authority,now:()=>clock,hasIdentity:()=>exists,
   persist:async candidate=>{writes++;if(extra.fail)throw Error('disk failure');exists=true;},...extra});
 const session=verifier.open(browser.publicKey.export({format:'jwk'}));
 const candidate={credentialId:'phone-fixture',publicKey:publicPhone(phone)};
 const signature=(role,key,context=session.context,body=candidate)=>sign(role==='browser'?'sha256':null,signedBytes(role,context,body),role==='browser'?{key,dsaEncoding:'ieee-p1363'}:key).toString('base64');
 const request={transactionId:session.context.transactionId,candidate,
   phoneSignature:signature('phone',phone.privateKey),desktopSignature:signature('desktop',desktop.privateKey),
   browserSignature:signature('browser',browser.privateKey),cookie:session.cookie,origin:authority.origin};
 return {verifier,session,candidate,signature,request,writes:()=>writes,setTime:n=>clock=n};
}
(async()=>{
 let f=fixture();let result=await f.verifier.redeem(f.request);assert.equal(result.status,'enrolled');assert.equal(f.writes(),1);
 await assert.rejects(f.verifier.redeem(f.request));assert.throws(()=>f.verifier.open(browser.publicKey.export({format:'jwk'})));
 console.log('PASS: genuine three-party proof persists once; replay and first-phone replacement refused.');
 for(const mutate of [
   r=>({...r,cookie:''}),r=>({...r,origin:'http://evil.test'}),r=>({...r,transactionId:'other'}),
   r=>({...r,candidate:{...r.candidate,credentialId:'other'}}),
   r=>({...r,candidate:{...r.candidate,publicKey:publicPhone(attacker)}}),
   r=>({...r,phoneSignature:Buffer.alloc(64).toString('base64')}),
   r=>({...r,desktopSignature:Buffer.alloc(64).toString('base64')}),
   r=>({...r,browserSignature:Buffer.alloc(64).toString('base64')}),
 ]){f=fixture();await assert.rejects(f.verifier.redeem(mutate(f.request)));assert.equal(f.writes(),0);await f.verifier.redeem(f.request);}
 console.log('PASS: substituted phone/credential, wrong origin, cookie, transaction and invalid signatures rejected; original controls succeed.');
 f=fixture();await assert.rejects(f.verifier.redeem({...f.request,desktopSignature:f.signature('desktop',attacker.privateKey)}));assert.equal(f.writes(),0);
 for(const [field,value] of Object.entries({transactionId:'other',nonce:'other',expiresAt:301001,appId:'evil',origin:'http://evil.test',desktopDeviceId:'other',browserKeyFingerprint:'0'.repeat(64)})){
   f=fixture();const altered={...f.session.context,[field]:value};
   const req={...f.request,phoneSignature:f.signature('phone',phone.privateKey,altered),desktopSignature:f.signature('desktop',desktop.privateKey,altered),browserSignature:f.signature('browser',browser.privateKey,altered)};
   await assert.rejects(f.verifier.redeem(req));assert.equal(f.writes(),0);
 }
 console.log('PASS: untrusted desktop signer and signatures over tampered context rejected.');
 for(const offset of [-1,0,1]){f=fixture();f.setTime(f.session.context.expiresAt+offset);if(offset<0)await f.verifier.redeem(f.request);else await assert.rejects(f.verifier.redeem(f.request),/expired/);assert.equal(f.writes(),offset<0?1:0);}
 f=fixture();f.verifier.cancel(f.session.context.transactionId);await assert.rejects(f.verifier.redeem(f.request));assert.equal(f.writes(),0);
 f=fixture();f.verifier.open(browser.publicKey.export({format:'jwk'}));await assert.rejects(f.verifier.redeem(f.request));
 console.log('PASS: exact expiry, cancellation and superseded ceremony fail closed.');
 f=fixture();const outcomes=await Promise.allSettled([f.verifier.redeem(f.request),f.verifier.redeem(f.request)]);assert.equal(outcomes.filter(r=>r.status==='fulfilled').length,1);assert.equal(f.writes(),1);
 f=fixture({fail:true});await assert.rejects(f.verifier.redeem(f.request),/disk failure/);await assert.rejects(f.verifier.redeem(f.request),/unavailable/);assert.equal(f.writes(),1);
 f=fixture();const restarted=new EnrollmentVerifier({authority,hasIdentity:()=>false,persist:async()=>{throw Error('unexpected write');}});await assert.rejects(restarted.redeem(f.request));
 console.log('PASS: simultaneous redemption writes once; failed persistence consumes proof; restart does not restore pending transactions.');
 const legacy=sign(null,Buffer.from(JSON.stringify({type:'keyless-auth-v1',challenge:f.session.context.nonce})),phone.privateKey).toString('base64');
 await assert.rejects(f.verifier.redeem({...f.request,phoneSignature:legacy}));assert.equal(f.writes(),0);
 assert.throws(()=>new EnrollmentVerifier({authority:{...authority,publicKeyFingerprintSha256Spki:'0'.repeat(64)},hasIdentity:()=>false,persist:()=>{}}),/fingerprint/);
 console.log('PASS: sign-in proof cannot authorize enrollment; corrupted authority configuration rejected.');
 console.log('Scope: isolated verifier with fixture keys and memory persistence only. No live configuration, private keys, or database accessed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
