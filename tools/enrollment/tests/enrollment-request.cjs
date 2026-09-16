'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const {createRequire}=require('node:module');
const {generateKeyPairSync,createHash,sign}=require('node:crypto');
const {DesktopEnrollmentGate}=require('../shared/desktop-enrollment-gate.cjs');
const local=createRequire(require('node:path').resolve(process.env.KEYLESS_TEST_DEPENDENCY_ROOT||require('node:path').resolve(__dirname,'../../..'),'mobile/package.json')),ts=local('typescript');
let nativeCalls=0;
const cache={};
function load(name){
 if(cache[name])return cache[name];
 const exports={};cache[name]=exports;
 const code=ts.transpileModule(fs.readFileSync(path.join(__dirname,'../../../mobile/src/crypto',name+'.ts'),'utf8'),
   {compilerOptions:{module:ts.ModuleKind.CommonJS,esModuleInterop:true,target:ts.ScriptTarget.ES2022}}).outputText;
 vm.runInNewContext(code,{exports,URL,TextEncoder,Date,require:id=>{
   if(id==='./enrollment')return load('enrollment');
   if(id.startsWith('expo-'))return new Proxy({__esModule:true}, {get(target,key){if(key==='__esModule')return true;return ()=>{nativeCalls++;throw Error('Must not access native identity while reviewing');};}});
   return local(id);
 }});return exports;
}
const {reviewEnrollmentRequest}=load('enrollment-request');
const desktop=generateKeyPairSync('ed25519'),attacker=generateKeyPairSync('ed25519');
const browser=generateKeyPairSync('ec',{namedCurve:'P-256'});
const context={transactionId:'fixture',nonce:'fresh-fixture',expiresAt:Date.now()+60000,appId:'web-demo',
 origin:'http://localhost:4000',desktopDeviceId:'desktop-fixture',
 browserKeyFingerprint:createHash('sha256').update(browser.publicKey.export({format:'der',type:'spki'})).digest('hex')};
const authority={desktopDeviceId:context.desktopDeviceId,appId:context.appId,origin:context.origin,
 publicKey:Buffer.from(desktop.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
const gate=new DesktopEnrollmentGate({...context,registeredBrowserPublicKey:browser.publicKey.export({format:'jwk'}),
 signDesktop:bytes=>sign(null,bytes,desktop.privateKey).toString('base64'),confirmCandidate:async()=>false});
assert.throws(()=>gate.requestForPhone());
gate.startLocally(context);
const envelope=gate.requestForPhone(),encoded=JSON.stringify(envelope);
const approved=reviewEnrollmentRequest(encoded,authority);
assert.equal(approved.request.origin,context.origin);assert.equal(nativeCalls,0);
assert(!encoded.includes('code'));assert(!encoded.includes('cookie'));assert(!encoded.includes('privateKey'));
console.log('PASS: locally initiated desktop request verifies on actual mobile code; review does not access biometrics or identity storage.');
for(const [field,value] of Object.entries({transactionId:'other',nonce:'other',expiresAt:context.expiresAt+1,
 appId:'other',origin:'http://evil.test',desktopDeviceId:'other',browserKeyFingerprint:'b'.repeat(64)})){
 assert.throws(()=>reviewEnrollmentRequest(JSON.stringify({...envelope,context:{...envelope.context,[field]:value}}),authority));
}
assert.throws(()=>reviewEnrollmentRequest(encoded,undefined));
assert.throws(()=>reviewEnrollmentRequest(encoded,{...authority,publicKey:Buffer.from(attacker.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')}));
assert.throws(()=>reviewEnrollmentRequest(JSON.stringify({...envelope,publicKey:authority.publicKey}),authority));
assert.throws(()=>reviewEnrollmentRequest(JSON.stringify({...envelope,signature:Buffer.alloc(64).toString('base64')}),authority));
console.log('PASS: all context substitutions, missing/wrong independent pin, supplied QR key and forged signature rejected.');
const expired={type:envelope.type,context:{...envelope.context,expiresAt:Date.now()-1}};
assert.throws(()=>reviewEnrollmentRequest(JSON.stringify({...expired,signature:sign(null,Buffer.from(JSON.stringify(expired)),desktop.privateKey).toString('base64')}),authority));
assert.throws(()=>reviewEnrollmentRequest('x'.repeat(4097),authority));
gate.cancelLocally();assert.throws(()=>gate.requestForPhone());
assert.equal(nativeCalls,0);
console.log('PASS: validly signed expired requests, oversized input and request issuance after local cancellation rejected.');
console.log('Scope: real desktop/mobile signature compatibility with fixture keys. Independent phone pin provisioning, transport and live UI are not connected.');
