'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),c=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),{createRequire}=require('node:module');
const local=createRequire(path.join(process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs'),'mobile/package.json')),ts=local('typescript'),nacl=local('tweetnacl'),b64=local('base64-js');
const {createPhoneProof,phoneProofHandler}=require('./phone-proof.cjs');
const audience='fixture:a09b0e2b-e04f-4ccb-a206-3803b9737a39',scope='fixture:fab35dd0-7321-46e5-8b0e-f3ebb103faf1',hostname='keyless-authority-test.onrender.com';
function setup(options={}){
 const service=c.generateKeyPairSync('ed25519'),phone=nacl.sign.keyPair(),events=[],controller=new AbortController();let secretBytes,clock=Date.now(),submissions=0;
 const proof=createPhoneProof({key:service.privateKey,hostname,audience,scope,now:()=>clock+(options.serverClockOffset||0)});
 const values={keyless_public_key:b64.fromByteArray(phone.publicKey),keyless_private_key:b64.fromByteArray(phone.secretKey),keyless_credential_id:'test-phone'};
 let source=fs.readFileSync(path.join(__dirname,'../../mobile/src/crypto/hostedPhoneProof.ts'),'utf8');
 source=source.replace('Q4YSGEjzxl74/OjjRbcezhP4S2J4H9TNncjxZPcXhFU=',Buffer.from(service.publicKey.export({format:'jwk'}).x,'base64url').toString('base64'));
 const exports={};
 vm.runInNewContext(ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,esModuleInterop:true}}).outputText,{exports,TextEncoder,Uint8Array,AbortController,Date:class extends Date{static now(){return clock;}},fetch:async(url,init)=>{
  assert.equal(init.credentials,'omit');assert.equal(init.redirect,'error');assert.equal(init.headers.Authorization,undefined);
  const input=JSON.parse(init.body);let envelope;
  if(url.endsWith('/challenge')){envelope=proof.challenge(input);if(options.badChallenge)envelope.signature=Buffer.alloc(64).toString('base64');}
  else{assert(url.endsWith('/approve'));submissions++;envelope=proof.approve(input);if(options.badReceipt)envelope.signature=Buffer.alloc(64).toString('base64');}
  return{status:200,url,headers:{get:n=>n==='content-type'?'application/json':null},text:async()=>JSON.stringify(envelope)};
 },require:name=>{
  if(name==='tweetnacl')return nacl;
  if(name==='base64-js')return{...b64,toByteArray:v=>{const bytes=b64.toByteArray(v);if(v===values.keyless_private_key)secretBytes=bytes;return bytes;}};
  if(name==='expo-crypto')return{getRandomBytes:n=>c.randomBytes(n),CryptoDigestAlgorithm:{SHA256:'sha256'},digest:async(_,bytes)=>new Uint8Array(c.createHash('sha256').update(bytes).digest())};
  if(name==='expo-secure-store')return{getItemAsync:async name=>{events.push(name);return values[name];}};
  if(name==='expo-local-authentication')return{hasHardwareAsync:async()=>true,isEnrolledAsync:async()=>true,authenticateAsync:async config=>{events.push('biometric');assert.equal(config.disableDeviceFallback,true);if(options.cancel)controller.abort();if(options.expire)clock+=61000;if(options.changeIdentity)values.keyless_credential_id='other';return{success:!options.deny};}};
  throw Error('Unexpected import');
 }});
 return{run:()=>exports.runHostedPhoneProof(controller.signal),events,secret:()=>secretBytes,submissions:()=>submissions,proof,phone,advance:()=>clock+=61000};
}
test('real mobile signature and server receipt verify with biometrics before private access',async()=>{const x=setup();await x.run();assert(x.events.indexOf('biometric')<x.events.indexOf('keyless_private_key'));assert.equal(x.submissions(),1);assert(x.secret().every(n=>n===0));});
for(const option of ['badChallenge','deny','cancel','expire'])test(option+' prevents private key access and submission',async()=>{const x=setup({[option]:true});await assert.rejects(x.run());assert(!x.events.includes('keyless_private_key'));assert.equal(x.submissions(),0);});
test('identity change prevents submission and wipes decoded secret',async()=>{const x=setup({changeIdentity:true});await assert.rejects(x.run());assert.equal(x.submissions(),0);assert(x.secret().every(n=>n===0));});
test('forged server receipt is not success',async()=>{const x=setup({badReceipt:true});await assert.rejects(x.run());assert.equal(x.submissions(),1);});
test('server rejects wrong phone signature, replay, expiry and restart',()=>{
 const x=setup(),input={publicKey:b64.fromByteArray(x.phone.publicKey),clientNonce:'a'.repeat(64)},challenge=x.proof.challenge(input),id=JSON.parse(challenge.payload).challengeId;
 const data={challengeId:id,signature:b64.fromByteArray(nacl.sign.detached(Buffer.from(JSON.stringify({type:'keyless-phone-proof-approval-v1',challenge:challenge.payload})),x.phone.secretKey))};
 assert.throws(()=>x.proof.approve({...data,signature:Buffer.alloc(64).toString('base64')}));
 x.proof.approve(data);assert.throws(()=>x.proof.approve(data));assert.throws(()=>setup().proof.approve(data));
 const expired=x.proof.challenge(input);x.advance();assert.throws(()=>x.proof.approve({challengeId:JSON.parse(expired.payload).challengeId,signature:data.signature}));
});
test('HTTP guard rejects browser origin and malformed body before processing',async()=>{
 const {Readable}=require('node:stream'),handler=phoneProofHandler({key:c.generateKeyPairSync('ed25519').privateKey,hostname,audience,scope});
 for(const extra of [{origin:'https://evil.example'},{'x-forwarded-proto':'http'},{'content-length':'99999'}]){
  const req=Readable.from([Buffer.from('{}')]);Object.assign(req,{method:'POST',url:'/phone-proof/challenge',headers:{host:hostname,'x-forwarded-proto':'https','content-type':'application/json',...extra},setTimeout(){}});
  let status;await handler(req,{setHeader(){},writeHead:n=>status=n,end(){}});assert(status>=400);
 }
});

test('valid signed challenge tolerates 148ms server clock lead',async()=>{const x=setup({serverClockOffset:148});await x.run();assert.equal(x.submissions(),1);});
test('valid signed challenge tolerates one second server clock lag',async()=>{const x=setup({serverClockOffset:-1000});await x.run();assert.equal(x.submissions(),1);});
test('server clock lead above five seconds is rejected before private access',async()=>{const x=setup({serverClockOffset:5001});await assert.rejects(x.run());assert(!x.events.includes('biometric'));assert(!x.events.includes('keyless_private_key'));assert.equal(x.submissions(),0);});
test('clock tolerance never extends the original local approval deadline',async()=>{const x=setup({serverClockOffset:4000,expire:true});await assert.rejects(x.run());assert(!x.events.includes('keyless_private_key'));assert.equal(x.submissions(),0);});
