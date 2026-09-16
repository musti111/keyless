'use strict';
const assert=require('node:assert/strict');
const {generateKeyPairSync,createHash,sign,verify}=require('node:crypto');
const {AdditionalPhoneGate}=require('../shared/additional-phone-gate.cjs');
const {signedBytes}=require('../shared/additional-phone-proof.cjs');
const browser=generateKeyPairSync('ec',{namedCurve:'P-256'}),phone=generateKeyPairSync('ed25519'),desktop=generateKeyPairSync('ed25519'),existing=generateKeyPairSync('ed25519');
function fixture(confirm=async()=>true){
 let now=1000,signs=0,revision='a'.repeat(64);
 const context={trustRevision:revision,authorizingCredentialId:'existing',transactionId:'fixture',nonce:'fresh-fixture-nonce',expiresAt:301000,appId:'web-demo',origin:'http://localhost:4000',desktopDeviceId:'desktop-fixture',browserKeyFingerprint:createHash('sha256').update(browser.publicKey.export({type:'spki',format:'der'})).digest('hex')};
 const gate=new AdditionalPhoneGate({...context,purpose:'keyless-local-add-phone-enrollment-v1',snapshot:()=>({revision,credentials:[{credentialId:'existing',publicKey:Buffer.from(existing.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')}]}),registeredBrowserPublicKey:browser.publicKey.export({format:'jwk'}),now:()=>now,confirmCandidate:confirm,
 signDesktop:bytes=>{signs++;return sign(null,bytes,desktop.privateKey).toString('base64');}});
 const candidate={credentialId:'phone-fixture',publicKey:Buffer.from(phone.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
 const setup=gate.startLocally(context,candidate);
 const req={code:setup.code,candidate,origin:context.origin,
 existingPhoneSignature:sign(null,signedBytes('existing-phone',context,candidate),existing.privateKey).toString('base64'),
 phoneSignature:sign(null,signedBytes('phone',context,candidate),phone.privateKey).toString('base64'),
 browserSignature:sign('sha256',signedBytes('browser',context,candidate),{key:browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64')};
 return {gate,req,context,signs:()=>signs,time:n=>now=n,changeTrust:()=>revision='b'.repeat(64)};
}
(async()=>{
 let f=fixture();const result=await f.gate.submit(f.req);assert(verify(null,signedBytes('desktop',f.context,f.req.candidate),desktop.publicKey,Buffer.from(result.desktopSignature,'base64')));assert.equal(f.signs(),1);await assert.rejects(f.gate.submit(f.req));
 console.log('PASS: valid locally approved request signs exact context once; replay rejected.');
 f=fixture();const wrong=f.req.code==='00000000'?'11111111':'00000000';
 const outcomes=await Promise.allSettled(Array.from({length:12},()=>f.gate.submit({...f.req,code:wrong})));
 assert(outcomes.every(r=>r.status==='rejected'));assert.equal(f.gate.status().attemptsRemaining,0);assert.equal(f.signs(),0);await assert.rejects(f.gate.submit(f.req));
 console.log('PASS: concurrent guesses share five attempts; correct sixth attempt rejected.');
 f=fixture();for(let i=0;i<4;i++)await assert.rejects(f.gate.submit({...f.req,code:'bad'}));await f.gate.submit(f.req);assert.equal(f.signs(),1);
 f=fixture();for(let i=0;i<5;i++)await assert.rejects(f.gate.submit({...f.req,phoneSignature:Buffer.alloc(64).toString('base64')}));await assert.rejects(f.gate.submit(f.req));assert.equal(f.signs(),0);
 console.log('PASS: valid fifth attempt allowed; invalid signatures consume budget with correct code.');
 for(const delta of [-1,0,1]){f=fixture();f.time(f.context.expiresAt+delta);if(delta<0)await f.gate.submit(f.req);else await assert.rejects(f.gate.submit(f.req));assert.equal(f.signs(),delta<0?1:0);assert(!('code' in f.gate.status()));}
 f=fixture();const expiry=f.gate.status().expiresAt;f.time(expiry);assert.equal(f.gate.status().state,'expired');assert.equal(f.gate.status().expiresAt,expiry);assert.throws(()=>f.gate.startLocally(f.context));
 console.log('PASS: exact expiry; polling cannot renew codes or disclose them.');
 f=fixture(async()=>false);await assert.rejects(f.gate.submit(f.req));assert.equal(f.signs(),0);
 let resolve;f=fixture(()=>new Promise(r=>resolve=r));const pending=f.gate.submit(f.req);await assert.rejects(f.gate.submit(f.req));f.gate.cancelLocally();resolve(true);await assert.rejects(pending);assert.equal(f.signs(),0);
 f=fixture(()=>new Promise(r=>resolve=r));const expired=f.gate.submit(f.req);f.time(f.context.expiresAt);resolve(true);await assert.rejects(expired);assert.equal(f.signs(),0);
 console.log('PASS: declined, cancelled and expired local approvals never sign; concurrent candidate blocked.');
 for(const change of [r=>({...r,origin:'http://evil.test'}),r=>({...r,browserSignature:Buffer.alloc(64).toString('base64')}),r=>({...r,candidate:{...r.candidate,credentialId:'attacker'}})]){f=fixture();await assert.rejects(f.gate.submit(change(f.req)));assert.equal(f.signs(),0);}
 console.log('PASS: wrong origin, browser proof and candidate substitution rejected.');
 f=fixture();await assert.rejects(f.gate.submit({...f.req,existingPhoneSignature:Buffer.alloc(64).toString('base64')}));assert.equal(f.signs(),0);
 f=fixture();f.changeTrust();await assert.rejects(f.gate.submit(f.req));assert.equal(f.signs(),0);
 f=fixture(()=>new Promise(r=>resolve=r));const stale=f.gate.submit(f.req);f.changeTrust();resolve(true);await assert.rejects(stale);assert.equal(f.signs(),0);
 f=fixture();for(const role of ['phone','existing-phone']){const request=f.gate.requestForPhone(role);const {signature,...payload}=request;assert.equal(payload.type,'keyless-add-phone-request-v1');assert.equal(payload.role,role);assert.deepEqual(payload.candidate,f.req.candidate);assert(verify(null,Buffer.from(JSON.stringify(payload)),desktop.publicKey,Buffer.from(signature,'base64')));assert(!('code' in payload));}
 assert.throws(()=>f.gate.requestForPhone('desktop'));f.changeTrust();assert.throws(()=>f.gate.requestForPhone('phone'));
 console.log('PASS: existing-phone proof required; changed trust before or during local approval refuses signing; role-specific phone requests are signed without setup code.');
 console.log('Scope: disposable keys and mocked local confirmation only; no live setup controls or database writes.');
})().catch(error=>{console.error(error);process.exitCode=1;});
