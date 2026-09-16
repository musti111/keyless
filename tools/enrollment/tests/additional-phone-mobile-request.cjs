'use strict';
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const req=require('node:module').createRequire(require('node:path').resolve(process.env.KEYLESS_TEST_DEPENDENCY_ROOT||require('node:path').resolve(__dirname,'../../..'),'mobile/package.json'));const ts=req('typescript'),nacl=req('tweetnacl'),base64=req('base64-js');
const {signedBytes}=require('../shared/additional-phone-proof.cjs');
const desktop=crypto.generateKeyPairSync('ed25519'),phone=nacl.sign.keyPair();let auth=0,reads=0;
const authority={appId:'web-demo',origin:'http://localhost:4000',desktopDeviceId:'desktop',publicKey:Buffer.from(desktop.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
const values={keyless_credential_id:'new-phone',keyless_public_key:base64.fromByteArray(phone.publicKey),keyless_private_key:base64.fromByteArray(phone.secretKey)};
const modules={};
function load(name){const exports={};const code=ts.transpileModule(fs.readFileSync(path.join(__dirname,'../../../mobile/src/crypto/'+name+'.ts'),'utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,esModuleInterop:true,target:ts.ScriptTarget.ES2022}}).outputText;vm.runInNewContext(code,{exports,URL,Date,TextEncoder,require:key=>{
 if(key==='tweetnacl')return nacl;if(key==='base64-js')return base64;
 if(key==='expo-secure-store')return {getItemAsync:async key=>{if(key==='keyless_private_key')reads++;return values[key];}};
 if(key==='expo-local-authentication')return {hasHardwareAsync:async()=>true,isEnrolledAsync:async()=>true,authenticateAsync:async()=>{auth++;return {success:true};}};
 if(key==='expo-crypto')return {CryptoDigestAlgorithm:{SHA256:'sha256'},digest:async(_,bytes)=>new Uint8Array(crypto.createHash('sha256').update(bytes).digest()).buffer};
 if(key==='./enrollment-authority')return {loadEnrollmentAuthority:async()=>authority};
 if(key==='./additional-phone')return modules.signer;throw Error(key);
 }});return exports;}
modules.signer=load('additional-phone');const review=load('additional-phone-request').reviewAdditionalPhoneRequest;
function payload(){const request={type:'keyless-add-phone-request-v1',role:'phone',context:{trustRevision:'a'.repeat(64),authorizingCredentialId:'existing-phone',transactionId:'fixture',nonce:'nonce',expiresAt:Date.now()+300000,appId:authority.appId,origin:authority.origin,desktopDeviceId:authority.desktopDeviceId,browserKeyFingerprint:'b'.repeat(64)},candidate:{credentialId:'new-phone',publicKey:values.keyless_public_key}};return {...request,signature:crypto.sign(null,Buffer.from(JSON.stringify(request)),desktop.privateKey).toString('base64')};}
(async()=>{
 const request=payload(),approval=await review(JSON.stringify(request));assert.equal(auth,0);const response=await approval.approve();assert.equal(auth,1);assert.equal(reads,1);assert(nacl.sign.detached.verify(signedBytes('phone',request.context,request.candidate),base64.toByteArray(response.signature),phone.publicKey));
 for(const change of [r=>({...r,role:'existing-phone'}),r=>({...r,candidate:{...r.candidate,credentialId:'attacker'}}),r=>({...r,context:{...r.context,origin:'http://evil.test'}}),r=>({...r,signature:Buffer.alloc(64).toString('base64')}),r=>({...r,authority}),r=>({...r,type:'keyless-enrollment-request-v1'})]){await assert.rejects(review(JSON.stringify(change(payload()))));}
 assert.equal(auth,1);assert.equal(reads,1);
 console.log('PASS: pinned desktop request verifies and produces a compatible role signature; tampered role/candidate/origin/signature, injected authority and first-phone request are rejected before biometrics.');
 console.log('Scope: real TypeScript modules and cryptography, mocked native APIs. No device deployment.');
})().catch(error=>{console.error(error);process.exitCode=1;});
