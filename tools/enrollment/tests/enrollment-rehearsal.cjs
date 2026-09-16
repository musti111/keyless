'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {generateKeyPairSync,createHash,sign}=require('node:crypto');
const {startRehearsal}=require('../rehearse-enrollment.cjs');
const {signedBytes}=require('../shared/enrollment-proof.cjs');
const desktop=generateKeyPairSync('ed25519'),phone=generateKeyPairSync('ed25519');
const authority={version:1,purpose:'keyless-local-first-phone-enrollment-v1',appId:'web-demo',origin:'http://localhost:4000',desktopDeviceId:'fixture',
 publicKey:desktop.publicKey.export({type:'spki',format:'pem'}),publicKeyFingerprintSha256Spki:createHash('sha256').update(desktop.publicKey.export({type:'spki',format:'der'})).digest('hex')};
const candidate={credentialId:'fixture-phone',publicKey:Buffer.from(phone.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
function fixture(confirmCandidate=async()=>true){let clock=1000;const r=startRehearsal({authority,privateKey:desktop.privateKey,confirmCandidate,now:()=>clock});
 const response={type:'keyless-enrollment-phone-response-v1',transactionId:r.request.context.transactionId,candidate,
 phoneSignature:sign(null,signedBytes('phone',r.request.context,candidate),phone.privateKey).toString('base64')};
 return {r,response,time:value=>clock=value};}
(async()=>{
 let f=fixture();assert.equal((await f.r.accept(JSON.stringify(f.response),f.r.setup.code)).status,'enrolled');
 assert.deepEqual(JSON.parse(fs.readFileSync(path.join(f.r.directory,'trusted-phone-keys.json'),'utf8')).credentials,[candidate]);
 await assert.rejects(f.r.accept(JSON.stringify(f.response),f.r.setup.code));
 for(const transform of [r=>({...r,transactionId:'other'}),r=>({...r,candidate:{...r.candidate,credentialId:'other'}}),r=>({...r,phoneSignature:Buffer.alloc(64).toString('base64')})]){
   f=fixture();await assert.rejects(f.r.accept(JSON.stringify(transform(f.response)),f.r.setup.code));assert.deepEqual(fs.readdirSync(f.r.directory),[]);f.r.cancel();
 }
 for(const reason of ['cancel','expiry','decline']){
   f=fixture(async()=>reason!=='decline');if(reason==='cancel')f.r.cancel();if(reason==='expiry')f.time(f.r.setup.expiresAt);
   await assert.rejects(f.r.accept(JSON.stringify(f.response),f.r.setup.code));assert.deepEqual(fs.readdirSync(f.r.directory),[]);f.r.cancel();
 }
 assert.throws(()=>startRehearsal({authority,privateKey:phone.privateKey,confirmCandidate:async()=>true}),/differs/);
 console.log('PASS: rehearsal consumes a genuine proof once and writes a disposable pin; substitutions, forged proof, cancellation, exact expiry, refusal and wrong desktop key do not enroll.');
 console.log('Scope: generated keys; no live private key accessed or live configuration modified.');
})().catch(error=>{console.error(error);process.exitCode=1;});
