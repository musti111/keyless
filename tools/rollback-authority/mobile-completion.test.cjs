'use strict';
const {test}=require('node:test'), assert=require('node:assert/strict'), c=require('node:crypto');
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),{createRequire}=require('node:module');
const local=createRequire(path.join(process.env.KEYLESS_TEST_REPO||require('./repo-path.cjs'),'mobile/package.json'));
const p=require('./protocol.cjs'), key=c.generateKeyPairSync('ed25519'), desktop=c.generateKeyPairSync('ed25519');
const publicKey=Buffer.from(key.publicKey.export({format:'jwk'}).x,'base64url').toString('base64');
const expected={audience:'fixture:receipt',scope:'fixture:phone',transactionId:'test-transaction',generation:0};
const exportsObject={};
vm.runInNewContext(local('typescript').transpileModule(fs.readFileSync(path.join(__dirname,'mobile/authority-completion.ts'),'utf8'),{compilerOptions:{target:99,module:1,esModuleInterop:true}}).outputText,
 {exports:exportsObject,TextEncoder,Uint8Array,Date,require:name=>name==='expo-crypto'?{
 CryptoDigestAlgorithm:{SHA256:'sha256'},digest:async(_,data)=>new Uint8Array(c.createHash('sha256').update(data).digest()),getRandomBytes:size=>new Uint8Array(c.randomBytes(size))}:local(name)});
function receipt(challenge,requestChange={},replyChange={}){
 const request=p.request(desktop.privateKey,expected.audience,'desktop','receipt',{scope:expected.scope,transactionId:expected.transactionId,challenge,...requestChange});
 const reply=p.seal({type:'keyless-anchor-response-test-v1',requestHash:p.hash(request.payload),issuedAt:Date.now(),state:{scope:expected.scope,phase:'active',generation:1,revision:'a'.repeat(64),transactionId:expected.transactionId},...replyChange},key.privateKey);
 return{request,reply};
}
test('mobile completion accepts signed confirmation bound to its fresh challenge',async()=>{
 let previous;
 for(let i=0;i<2;i++)await exportsObject.submitConfirmed({},expected,publicKey,async(_,challenge)=>{assert.match(challenge,/^[a-f0-9]{64}$/);assert.notEqual(challenge,previous);previous=challenge;return receipt(challenge);});
});
test('mobile completion rejects forged, replayed and unrelated confirmations',async()=>{
 const challenge='b'.repeat(64), verify=result=>exportsObject.verifyCompletion(result,expected,publicKey,challenge);
 await assert.rejects(verify(receipt('c'.repeat(64))));
 for(const change of [{scope:'fixture:other'},{transactionId:'other'}])await assert.rejects(verify(receipt(challenge,change)));
 const forged=receipt(challenge); forged.reply.signature=Buffer.alloc(64).toString('base64');await assert.rejects(verify(forged));
 await assert.rejects(verify(receipt(challenge,{}, {issuedAt:Date.now()-60000})));
 await assert.rejects(verify(receipt(challenge,{}, {requestHash:'0'.repeat(64)})));
});
test('mobile completion refuses pending and wrong-generation state, propagates connection failure',async()=>{
 const challenge='d'.repeat(64), original=JSON.parse(receipt(challenge).reply.payload).state;
 for(const change of [{phase:'pending'},{generation:0},{generation:2},{transactionId:'other'},{scope:'fixture:other'}])
 await assert.rejects(exportsObject.verifyCompletion(receipt(challenge,{}, {state:{...original,...change}}),expected,publicKey,challenge));
 await assert.rejects(exportsObject.submitConfirmed({},expected,publicKey,async()=>{throw Error('Offline');}),/Offline/);
});
