'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const {createRequire}=require('node:module');
const localRequire=createRequire(require('node:path').resolve(process.env.KEYLESS_TEST_DEPENDENCY_ROOT||require('node:path').resolve(__dirname,'../../..'),'mobile/package.json'));
const ts=localRequire('typescript'),nacl=localRequire('tweetnacl'),base64=localRequire('base64-js');
const {signedBytes}=require('../shared/additional-phone-proof.cjs');
const source=fs.readFileSync(require('node:path').join(__dirname,'../../../mobile/src/crypto/additional-phone.ts'),'utf8');
const code=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,esModuleInterop:true,target:ts.ScriptTarget.ES2022}}).outputText;
const pair=nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(7));
function fixture(auth=async()=>({success:true}),role='phone') {
 let time=1000,privateReads=0,signs=0,lastSecret;
 const values={keyless_credential_id:'fixture-phone',keyless_public_key:base64.fromByteArray(pair.publicKey),keyless_private_key:base64.fromByteArray(pair.secretKey)};
 const detached=(bytes,key)=>{signs++;lastSecret=key;return nacl.sign.detached(bytes,key);};detached.verify=nacl.sign.detached.verify;
 const exports={};vm.runInNewContext(code,{exports,URL,TextEncoder,Date:{now:()=>time},require:name=>{
  if(name==='expo-secure-store')return {getItemAsync:async key=>{if(key==='keyless_private_key')privateReads++;return values[key];}};
  if(name==='expo-local-authentication')return {hasHardwareAsync:async()=>true,isEnrolledAsync:async()=>true,authenticateAsync:auth};
  if(name==='tweetnacl')return {sign:{detached}};
  if(name==='base64-js')return base64;throw Error(name);
 }});
 const context={transactionId:'fixture',nonce:'nonce',expiresAt:301000,appId:'web-demo',origin:'http://localhost:4000',desktopDeviceId:'desktop',browserKeyFingerprint:'a'.repeat(64),trustRevision:'b'.repeat(64),authorizingCredentialId:role==='phone'?'existing-phone':'fixture-phone'};
 return {approval:exports.createAdditionalPhoneApproval(context,role==='phone'?{credentialId:values.keyless_credential_id,publicKey:values.keyless_public_key}:{credentialId:'new-phone',publicKey:base64.fromByteArray(nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(9)).publicKey)},role),context,values,time:n=>time=n,reads:()=>privateReads,signs:()=>signs,secret:()=>lastSecret};
}
(async()=>{
 let f=fixture();const proof=await f.approval.approve();
 assert(nacl.sign.detached.verify(signedBytes('phone',f.context,proof.candidate),base64.toByteArray(proof.signature),pair.publicKey));
 assert(f.secret().every(byte=>byte===0));assert.equal(f.signs(),1);await assert.rejects(f.approval.approve());
 assert.deepEqual(Object.keys(proof).sort(),['authorizingCredentialId','candidate','role','signature','transactionId','type']);
 console.log('PASS: real phone signature matches desktop protocol; repeat approval refused; decoded secret wiped; output contains only public candidate and signature.');
 f=fixture(async()=>({success:false}));await assert.rejects(f.approval.approve());assert.equal(f.reads(),0);
 f=fixture();f.approval.cancel();await assert.rejects(f.approval.approve());assert.equal(f.reads(),0);
 let release;f=fixture(()=>new Promise(resolve=>release=resolve));let pending=f.approval.approve();
 while(!release)await new Promise(resolve=>setImmediate(resolve));f.approval.cancel();release({success:true});await assert.rejects(pending);assert.equal(f.reads(),0);
 release=undefined;f=fixture(()=>new Promise(resolve=>release=resolve));pending=f.approval.approve();
 while(!release)await new Promise(resolve=>setImmediate(resolve));f.time(301000);release({success:true});await assert.rejects(pending);assert.equal(f.reads(),0);
 console.log('PASS: biometric refusal, cancellation and exact expiry while biometrics pending never load the private key or return a proof.');
 f=fixture(async()=>{f.values.keyless_credential_id='substituted';return {success:true};});await assert.rejects(f.approval.approve());assert.equal(f.signs(),0);
 f=fixture();f.context.origin='http://attacker.test';const original=await f.approval.approve();
 assert(nacl.sign.detached.verify(signedBytes('phone',{...f.context,origin:'http://localhost:4000'},original.candidate),base64.toByteArray(original.signature),pair.publicKey));
 console.log('PASS: local identity changes refused; caller mutation cannot change the reviewed context snapshot.');
 f=fixture();f.values.keyless_public_key='invalid';await assert.rejects(f.approval.approve(),/KEYLESS_SETUP:IDENTITY_FORMAT/);assert.equal(f.reads(),0);
 f=fixture(async()=>{throw Error('NATIVE-SENTINEL-DO-NOT-DISPLAY');});
 try {await f.approval.approve();assert.fail('Expected biometric error');}catch(error){assert.equal(error.message,'KEYLESS_SETUP:BIOMETRIC_PROMPT');assert(!error.message.includes('SENTINEL'));}
 console.log('PASS: diagnostic stage identifies pre-biometric identity failure and strips native error details.');
 f=fixture(async()=>({success:true}),'existing-phone');const sponsor=await f.approval.approve();assert.equal(sponsor.role,'existing-phone');assert(nacl.sign.detached.verify(signedBytes('existing-phone',f.context,sponsor.candidate),base64.toByteArray(sponsor.signature),pair.publicKey));assert(!nacl.sign.detached.verify(signedBytes('phone',f.context,sponsor.candidate),base64.toByteArray(sponsor.signature),pair.publicKey));
 f=fixture();f.values.keyless_credential_id='wrong-phone';await assert.rejects(f.approval.approve());assert.equal(f.reads(),0);
 f=fixture(async()=>({success:true}),'existing-phone');f.values.keyless_credential_id='wrong-existing-phone';await assert.rejects(f.approval.approve());assert.equal(f.reads(),0);
 console.log('PASS: existing phone signs the candidate under its separate role; requests intended for another phone fail before private key access.');
 console.log('Scope: actual TypeScript signer with real NaCl and mocked native biometrics/storage. Physical Face ID and authenticated transport remain untested.');
})().catch(error=>{console.error(error);process.exitCode=1;});
