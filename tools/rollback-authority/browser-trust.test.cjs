'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),c=require('node:crypto'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {DatabaseSync}=require('node:sqlite'),{initializeFixture,openAuthority}=require('./authority.cjs'),{createBrowserSignin}=require('./browser-signin.cjs'),p=require('./protocol.cjs');
const pem=k=>k.export({type:'spki',format:'pem'}),raw=k=>Buffer.from(k.export({format:'jwk'}).x,'base64url').toString('base64');
function fixture(){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-browser-trust-')),filename=path.join(root,'authority.sqlite'),service=c.generateKeyPairSync('ed25519'),phone=c.generateKeyPairSync('ed25519'),desktop=c.generateKeyPairSync('ed25519');
 const scope='fixture:browser-trust',audience='fixture:service',publicKey=raw(phone.publicKey),doc={version:1,credentials:[{credentialId:'fixture-phone',publicKey}]};
 initializeFixture(filename,{scope,audience,clientId:'test-client',clientKey:pem(desktop.publicKey),issuerKey:pem(desktop.publicKey),revision:p.hash(JSON.stringify(doc)),recoveryPolicy:{document:JSON.stringify(doc)}});
 let authority=openAuthority(filename,service.privateKey);
 const options={key:service.privateKey,hostname:'authority.example.test',scope,audience,phonePublicKey:publicKey,authorizePhone:(s,k)=>authority.authorizePhone(s,k)};
 const browser=createBrowserSignin(options);
 function update(document=doc,phase='active',generation=1){const db=new DatabaseSync(filename);try{const payload=JSON.stringify(document);db.prepare('UPDATE anchors SET state=?,policy=? WHERE scope=?').run(JSON.stringify({scope,phase,generation,revision:p.hash(payload),transactionId:null}),JSON.stringify({document:payload}),scope);}finally{db.close();}}
 function challenge(b){return browser.challenge({publicKey,clientNonce:'a'.repeat(64),code:b.code});}
 function proof(envelope){return{challengeId:JSON.parse(envelope.payload).challengeId,signature:c.sign(null,Buffer.from(JSON.stringify({type:'keyless-browser-test-approval-v1',challenge:envelope.payload})),phone.privateKey).toString('base64')};}
 return{filename,doc,scope,publicKey,browser,update,challenge,proof,authorize:(s=scope,k=publicKey)=>authority.authorizePhone(s,k),restart(){authority.close();authority=openAuthority(filename,service.privateKey);},close:()=>authority.close()};
}
test('authority trust is checked before challenge, approval and each protected read',()=>{const x=fixture();try{
 const a=x.browser.start(),b=x.browser.start(),pending=x.proof(x.challenge(b));x.browser.approve(x.proof(x.challenge(a)));assert(x.browser.content(a.token));
 x.update({...x.doc,revoked:x.doc.credentials});
 assert.throws(()=>x.browser.approve(pending));assert.throws(()=>x.browser.status(a.token));assert.throws(()=>x.browser.content(a.token));assert.throws(()=>x.browser.start());x.restart();assert.throws(x.authorize);
}finally{x.close();}});
test('pending trust and changed generations invalidate sessions permanently',()=>{const x=fixture();try{
 const a=x.browser.start();x.browser.approve(x.proof(x.challenge(a)));x.update(x.doc,'pending');assert.throws(()=>x.browser.content(a.token));
 x.update(x.doc,'active',2);assert.throws(()=>x.browser.content(a.token));const b=x.browser.start();const proof=x.proof(x.challenge(b));x.update(x.doc,'active',3);assert.throws(()=>x.browser.approve(proof));
 const d=x.browser.start();x.close();assert.throws(()=>x.browser.status(d.token));x.restart=()=>{};
}finally{try{x.close();}catch{}}});
test('wrong scope, missing enrollment, duplicate keys and mismatched policy are denied',()=>{const x=fixture();try{
 assert.throws(()=>x.authorize('fixture:other'));assert.throws(()=>x.authorize(x.scope,raw(c.generateKeyPairSync('ed25519').publicKey)));
 for(const document of [{version:1,credentials:[]},{...x.doc,credentials:[...x.doc.credentials,...x.doc.credentials]},{...x.doc,revoked:[{credentialId:'fixture-phone',publicKey:raw(c.generateKeyPairSync('ed25519').publicKey)}]}]){x.update(document);assert.throws(x.authorize);}
 x.update();const db=new DatabaseSync(x.filename);db.prepare('UPDATE anchors SET policy=?').run(JSON.stringify({document:JSON.stringify({version:1,credentials:[]})}));db.close();assert.throws(x.authorize);
}finally{x.close();}});
test('provider failures and async/false decisions never fall back to diagnostic allowlist',()=>{
 for(const authorizePhone of [()=>false,()=>Promise.resolve(true),()=>{throw Error('offline');}]){
  const browser=createBrowserSignin({key:c.generateKeyPairSync('ed25519').privateKey,hostname:'authority.example.test',audience:'fixture:a',scope:'fixture:s',phonePublicKey:raw(c.generateKeyPairSync('ed25519').publicKey),authorizePhone});assert.throws(()=>browser.start());
 }
});
test('signed recovery-authorized revocation blocks existing and pending browser sessions after restart',async()=>{
 const repo=process.env.KEYLESS_TEST_REPO||require('./repo-path.cjs');
 const {fixture:setup}=require(path.join(repo,'tools/enrollment/tests/recovery-setup.cjs'));
 const {createRevocationSession}=require(path.join(repo,'tools/enrollment/shared/revocation-session.cjs'));
 const possession=require('./recovery-possession.cjs'),revocation=require('./revocation-verifier.cjs');
 const f=setup();await f.submit();
 const scope='fixture:browser-revocation',audience='fixture:service',clientId='test-client',service=c.generateKeyPairSync('ed25519'),publicKey=raw(f.phone.publicKey);
 const document=fs.readFileSync(f.filename,'utf8'),policy={document,recoveryId:f.store.snapshot().recovery[0].id,desktopPublicKey:f.options.authority.publicKey,browserPublicKeyJwk:f.options.registeredBrowser.publicKeyJwk,recoveryPublicKey:possession.publicKey(f.localCode(),scope)};
 const filename=path.join(path.dirname(f.filename),'authority.sqlite');
 initializeFixture(filename,{scope,audience,clientId,clientKey:f.options.authority.publicKey,issuerKey:f.options.authority.publicKey,revision:p.hash(document),recoveryPolicy:policy});
 let authority=openAuthority(filename,service.privateKey);
 try{
  const browser=createBrowserSignin({key:service.privateKey,hostname:'authority.example.test',audience,scope,phonePublicKey:publicKey,authorizePhone:(s,k)=>authority.authorizePhone(s,k)});
  function request(){const b=browser.start(),ch=browser.challenge({code:b.code,publicKey,clientNonce:c.randomBytes(32).toString('hex')});return{b,proof:{challengeId:JSON.parse(ch.payload).challengeId,signature:c.sign(null,Buffer.from(JSON.stringify({type:'keyless-browser-test-approval-v1',challenge:ch.payload})),f.phone.privateKey).toString('base64')}};}
  const a=request(),b=request();browser.approve(a.proof);assert(browser.content(a.b.token));
  const session=createRevocationSession({...f.options,recoveryId:policy.recoveryId,approveLocally:async()=>({code:f.localCode(),confirmed:true})}),context=session.publicContext.context;
  const bundle={audience,scope,generation:0,context,desktopSignature:c.sign(null,revocation.bytes('desktop',context),f.options.privateKey).toString('base64'),browserSignature:c.sign('sha256',revocation.bytes('browser',context),{key:f.browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64')};
  bundle.recoverySignature=possession.sign(f.localCode(),scope,revocation.binding(bundle));bundle.browserBindingSignature=c.sign('sha256',revocation.binding(bundle),{key:f.browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
  // Use the actual signed authority protocol, including response binding.
  function invoke(action,args){const req=p.request(f.options.privateKey,audience,clientId,action,args);return p.response(authority.handle(req),service.publicKey,req);}
  const pending=invoke('prepare-revocation',{scope,bundle});assert.equal(pending.phase,'pending');assert.throws(()=>browser.content(a.b.token));assert.throws(()=>browser.approve(b.proof));
  invoke('finish',{scope,transactionId:context.transactionId,installedRevision:pending.nextRevision});authority.close();authority=openAuthority(filename,service.privateKey);
  assert.throws(()=>browser.start());assert.throws(()=>browser.content(a.b.token));assert.throws(()=>authority.authorizePhone(scope,publicKey));
 }finally{authority.close();}
});
