'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {generateKeyPairSync,createHash,sign}=require('node:crypto');
const {AdditionalPhoneVerifier,signedBytes}=require('../shared/additional-phone-proof.cjs');
const {createAdditionalPhoneStore}=require('../shared/additional-phone-store.cjs');
const first=require('../shared/enrollment-proof.cjs');
function fixture(){
 const desktop=generateKeyPairSync('ed25519'),existing=generateKeyPairSync('ed25519'),phone=generateKeyPairSync('ed25519'),browser=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const publicPhone=key=>Buffer.from(key.export({format:'jwk'}).x,'base64url').toString('base64');
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-add-proof-')),filename=path.join(directory,'trusted-phone-keys.json');
 const prior={credentialId:'existing-phone',publicKey:publicPhone(existing.publicKey)};
 fs.writeFileSync(filename,JSON.stringify({version:1,credentials:[prior]}));
 const store=createAdditionalPhoneStore(directory);let clock=1000000;
 const authority={version:1,purpose:'keyless-local-add-phone-enrollment-v1',appId:'web-demo',origin:'http://localhost:4000',desktopDeviceId:'fixture-desktop',publicKey:desktop.publicKey.export({format:'pem',type:'spki'}),publicKeyFingerprintSha256Spki:createHash('sha256').update(desktop.publicKey.export({format:'der',type:'spki'})).digest('hex')};
 const options={authority,registeredBrowserPublicKey:browser.publicKey.export({format:'jwk'}),...store,now:()=>clock};
 const verifier=new AdditionalPhoneVerifier(options),session=verifier.openLocally(prior.credentialId);
 const candidate={credentialId:'new-phone',publicKey:publicPhone(phone.publicKey)};
 const proofFor=(context=session.context,target=candidate)=>({transactionId:context.transactionId,cookie:session.cookie,origin:authority.origin,candidate:target,
  phoneSignature:sign(null,signedBytes('phone',context,target),phone.privateKey).toString('base64'),
  existingPhoneSignature:sign(null,signedBytes('existing-phone',context,target),existing.privateKey).toString('base64'),
  desktopSignature:sign(null,signedBytes('desktop',context,target),desktop.privateKey).toString('base64'),
  browserSignature:sign('sha256',signedBytes('browser',context,target),{key:browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64')});
 return {verifier,session,proof:proofFor(),proofFor,filename,store,prior,options,phone,existing,desktop,browser,candidate,setTime:value=>clock=value};
}
if(require.main===module){
let f=fixture();assert.equal(f.verifier.redeem(f.proof).status,'added');assert.deepEqual(JSON.parse(fs.readFileSync(f.filename)).credentials,[f.prior,f.candidate]);assert.throws(()=>f.verifier.redeem(f.proof));
for(const field of ['phoneSignature','existingPhoneSignature','desktopSignature','browserSignature']){
 f=fixture();const original=fs.readFileSync(f.filename,'utf8');assert.throws(()=>f.verifier.redeem({...f.proof,[field]:Buffer.alloc(64).toString('base64')}));assert.equal(fs.readFileSync(f.filename,'utf8'),original);assert.equal(f.verifier.redeem(f.proof).status,'added');
}
for(const changes of [{cookie:'wrong'},{origin:'http://evil.test'},{transactionId:'another'}, {candidate:{credentialId:'changed',publicKey:Buffer.alloc(32).toString('base64')}}]){f=fixture();assert.throws(()=>f.verifier.redeem({...f.proof,...changes}));assert.equal(f.store.snapshot().credentials.length,1);}
console.log('PASS: all four approvals required; existing phone preserved; wrong browser, origin, transaction and candidate rejected.');
for(const change of [{trustRevision:'a'.repeat(64)},{authorizingCredentialId:'another'},{appId:'another'},{browserKeyFingerprint:'b'.repeat(64)}]){f=fixture();assert.throws(()=>f.verifier.redeem(f.proofFor({...f.session.context,...change})));assert.equal(f.store.snapshot().credentials.length,1);}
f=fixture();const firstSignature=sign(null,first.signedBytes('phone',f.session.context,f.candidate),f.phone.privateKey).toString('base64');assert.throws(()=>f.verifier.redeem({...f.proof,phoneSignature:firstSignature}));
f=fixture();assert.throws(()=>f.verifier.redeem({...f.proof,existingPhoneSignature:sign(null,signedBytes('existing-phone',f.session.context,f.candidate),f.phone.privateKey).toString('base64')}));
f=fixture();assert.throws(()=>f.verifier.redeem({...f.proof,existingPhoneSignature:sign(null,signedBytes('phone',f.session.context,f.candidate),f.existing.privateKey).toString('base64')}));
assert.throws(()=>new AdditionalPhoneVerifier({...f.options,authority:{...f.options.authority,purpose:'keyless-local-first-phone-enrollment-v1'}}));
console.log('PASS: signatures bind trust revision, authorizing phone, app and browser; first-phone signatures, role swapping, self-authorization and first-phone authority refused.');
f=fixture();f.setTime(f.session.context.expiresAt);assert.throws(()=>f.verifier.redeem(f.proof),/expired/);
f=fixture();f.verifier.cancel();assert.throws(()=>f.verifier.redeem(f.proof));
f=fixture();f.verifier.openLocally(f.prior.credentialId);assert.throws(()=>f.verifier.redeem(f.proof));
f=fixture();const revision=f.store.snapshot().revision;f.store.append({credentialId:'concurrent-phone',publicKey:Buffer.alloc(32,77).toString('base64')},revision);const changed=fs.readFileSync(f.filename,'utf8');assert.throws(()=>f.verifier.redeem(f.proof),/Trust changed/);assert.equal(fs.readFileSync(f.filename,'utf8'),changed);
f=fixture();const restarted=new AdditionalPhoneVerifier(f.options);assert.throws(()=>restarted.redeem(f.proof));
f=fixture();assert.throws(()=>f.verifier.openLocally('not-trusted'));
console.log('PASS: exact expiry, cancellation, superseded setup, restart and changed trust prevent persistence.');
f=fixture();let writes=0;const failed=new AdditionalPhoneVerifier({...f.options,append(){writes++;throw Error('Disk write refused');}});const failedSession=failed.openLocally(f.prior.credentialId);const failedProof={...f.proofFor(failedSession.context),cookie:failedSession.cookie};assert.throws(()=>failed.redeem(failedProof),/Disk write refused/);assert.throws(()=>failed.redeem(failedProof));assert.equal(writes,1);assert.equal(f.store.snapshot().credentials.length,1);
f=fixture();let reads=0;const slow=new AdditionalPhoneVerifier({...f.options,snapshot(){const result=f.store.snapshot();if(++reads===2)f.setTime(1300000);return result;}});const slowSession=slow.openLocally(f.prior.credentialId);assert.throws(()=>slow.redeem({...f.proofFor(slowSession.context),cookie:slowSession.cookie}),/expired/);assert.equal(f.store.snapshot().credentials.length,1);
console.log('PASS: failed persistence consumes the approval; expiry during final trust read prevents writing.');
console.log('Scope: generated keys and real disposable store; additional-phone protocol only, no mobile/HTTP integration or live changes.');

}
module.exports={fixture};
