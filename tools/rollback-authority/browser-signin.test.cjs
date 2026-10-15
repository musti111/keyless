'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),c=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),{createRequire}=require('node:module');
const local=createRequire(path.join(process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs'),'mobile/package.json')),ts=local('typescript'),nacl=local('tweetnacl'),b64=local('base64-js');
const {createBrowserSignin,browserSigninHandler}=require('./browser-signin.cjs');
const audience='fixture:a09b0e2b-e04f-4ccb-a206-3803b9737a39',scope='fixture:fab35dd0-7321-46e5-8b0e-f3ebb103faf1',hostname='keyless-authority-test.onrender.com';
function setup(options={}){
 const service=c.generateKeyPairSync('ed25519'),phone=nacl.sign.keyPair(),events=[],controller=new AbortController();let secretBytes,clock=Date.now(),submissions=0;
 const proof=createBrowserSignin({key:service.privateKey,hostname,audience,scope,phonePublicKey:b64.fromByteArray(phone.publicKey),now:()=>clock+(options.serverClockOffset||0)});
 const browser=proof.start();
 const values={keyless_public_key:b64.fromByteArray(phone.publicKey),keyless_private_key:b64.fromByteArray(phone.secretKey),keyless_credential_id:'test-phone'};
 let source=fs.readFileSync(path.join(__dirname,'../../mobile/src/crypto/hostedBrowserSignin.ts'),'utf8');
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
 return{run:()=>exports.runHostedBrowserSignin(browser.code,controller.signal),events,secret:()=>secretBytes,submissions:()=>submissions,proof,phone,browser,advance:()=>clock+=61000};
}
test('real mobile signature and server receipt verify with biometrics before private access',async()=>{const x=setup();await x.run();assert(x.events.indexOf('biometric')<x.events.indexOf('keyless_private_key'));assert.equal(x.submissions(),1);assert(x.proof.status(x.browser.token).approved);assert(x.proof.content(x.browser.token));assert.throws(()=>x.proof.content('other-browser'));assert(x.secret().every(n=>n===0));});
for(const option of ['badChallenge','deny','cancel','expire'])test(option+' prevents private key access and submission',async()=>{const x=setup({[option]:true});await assert.rejects(x.run());assert(!x.events.includes('keyless_private_key'));assert.equal(x.submissions(),0);});
test('identity change prevents submission and wipes decoded secret',async()=>{const x=setup({changeIdentity:true});await assert.rejects(x.run());assert.equal(x.submissions(),0);assert(x.secret().every(n=>n===0));});
test('forged server receipt is not success',async()=>{const x=setup({badReceipt:true});await assert.rejects(x.run());assert.equal(x.submissions(),1);});
function fixture(){const service=c.generateKeyPairSync('ed25519'),phone=nacl.sign.keyPair();let clock=Date.now();const state=createBrowserSignin({key:service.privateKey,hostname,audience,scope,phonePublicKey:b64.fromByteArray(phone.publicKey),now:()=>clock});return{state,phone,advance:ms=>clock+=ms};}
function challenge(x,browser){return x.state.challenge({code:browser.code,publicKey:b64.fromByteArray(x.phone.publicKey),clientNonce:'a'.repeat(64)});}
function signature(x,envelope,type='keyless-browser-test-approval-v1'){return{challengeId:JSON.parse(envelope.payload).challengeId,signature:b64.fromByteArray(nacl.sign.detached(Buffer.from(JSON.stringify({type,challenge:envelope.payload})),x.phone.secretKey))};}
test('approval is bound to one browser, domain and configured phone; replay/logout fail closed',()=>{
 const x=fixture(),a=x.state.start(),b=x.state.start();assert.throws(()=>x.state.content(a.token));
 assert.throws(()=>x.state.challenge({code:a.code,publicKey:b64.fromByteArray(nacl.sign.keyPair().publicKey),clientNonce:'a'.repeat(64)}));
 const ca=challenge(x,a),cb=challenge(x,b),sa=signature(x,ca);
 assert.throws(()=>x.state.approve(signature(x,ca,'keyless-phone-proof-approval-v1')));
 assert.throws(()=>x.state.approve({...sa,challengeId:JSON.parse(cb.payload).challengeId}));
 x.state.approve(sa);assert(x.state.content(a.token));assert.throws(()=>x.state.content(b.token));assert.throws(()=>x.state.approve(sa));
 x.state.logout(a.token);assert.throws(()=>x.state.content(a.token));assert.throws(()=>x.state.approve(sa));
});
test('pending expiry, challenge expiry, session expiry, restart and cancellation reject access',()=>{
 const x=fixture(),a=x.state.start(),ca=challenge(x,a);x.advance(61000);assert.throws(()=>x.state.approve(signature(x,ca)));
 x.advance(60000);assert.throws(()=>x.state.status(a.token));
 const b=x.state.start(),cb=challenge(x,b);x.state.approve(signature(x,cb));x.advance(300001);assert.throws(()=>x.state.content(b.token));
 const d=x.state.start(),cd=challenge(x,d);x.state.logout(d.token);assert.throws(()=>x.state.approve(signature(x,cd)));
 assert.throws(()=>fixture().state.content(d.token));
});
test('new request invalidates old browser request; bounded session storage',()=>{
 const x=fixture(),a=x.state.start(),ca=challenge(x,a);x.state.start(a.token);assert.throws(()=>x.state.approve(signature(x,ca)));
 for(let i=0;i<31;i++)x.state.start();assert.throws(()=>x.state.start());x.advance(120001);assert(x.state.start());
});
test('HTTP routes enforce origin, host, HTTPS, cookie ownership and private content',async()=>{
 const {Readable}=require('node:stream'),service=c.generateKeyPairSync('ed25519'),phone=nacl.sign.keyPair();
 const handler=browserSigninHandler({key:service.privateKey,hostname,audience,scope,phonePublicKey:b64.fromByteArray(phone.publicKey)});
 async function call(route,body={},extra={},method='POST'){
  const req=Readable.from([Buffer.from(JSON.stringify(body))]);Object.assign(req,{method,url:'/browser-test'+route,headers:{host:hostname,'x-forwarded-proto':'https','content-type':'application/json',origin:'https://'+hostname,...extra},setTimeout(){}});
  const headers={};let status=200,result;await handler(req,{setHeader:(k,v)=>headers[k]=v,writeHead:(s,h)=>{status=s;Object.assign(headers,h);},end:b=>result=b});return{status,headers,body:result};
 }
 for(const extra of [{origin:'https://evil.example'},{origin:undefined},{host:'evil.example'},{'x-forwarded-proto':'http'},{'content-length':'99999'}])assert((await call('/start',{},extra)).status>=400);
 const a=await call('/start');assert.equal(a.status,200);const cookie=a.headers['Set-Cookie'];assert.match(cookie,/Secure; HttpOnly; SameSite=Strict/);const cookiePair=cookie.split(';')[0];
 assert.equal((await call('/content',{}, {cookie:cookiePair})).status,400);assert.equal((await call('/status')).status,400);
 const ch=await call('/challenge',{code:JSON.parse(a.body).code,publicKey:b64.fromByteArray(phone.publicKey),clientNonce:'a'.repeat(64)},{origin:undefined});assert.equal(ch.status,200);
 const envelope=JSON.parse(ch.body),sig=signature({phone},envelope);assert.equal((await call('/approve',sig,{origin:undefined})).status,200);
 assert.equal((await call('/content',{}, {cookie:cookiePair})).status,200);assert.equal((await call('/content')).status,400);
 assert.equal((await call('/logout',{}, {cookie:cookiePair})).status,200);assert.equal((await call('/content',{}, {cookie:cookiePair})).status,400);
 const page=await call('',{}, {},'GET');assert.equal(page.status,200);assert.match(page.headers['Content-Security-Policy'],/frame-ancestors 'none'/);
 const script=await call('/ui.js',{}, {},'GET');assert.equal(script.status,200);new vm.Script(script.body);
});

test('valid signed challenge tolerates 148ms server clock lead',async()=>{const x=setup({serverClockOffset:148});await x.run();assert.equal(x.submissions(),1);});
test('valid signed challenge tolerates one second server clock lag',async()=>{const x=setup({serverClockOffset:-1000});await x.run();assert.equal(x.submissions(),1);});
test('server clock lead above five seconds is rejected before private access',async()=>{const x=setup({serverClockOffset:5001});await assert.rejects(x.run());assert(!x.events.includes('biometric'));assert(!x.events.includes('keyless_private_key'));assert.equal(x.submissions(),0);});
test('clock tolerance never extends the original local approval deadline',async()=>{const x=setup({serverClockOffset:4000,expire:true});await assert.rejects(x.run());assert(!x.events.includes('keyless_private_key'));assert.equal(x.submissions(),0);});
