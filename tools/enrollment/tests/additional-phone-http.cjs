'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),http=require('node:http'),vm=require('node:vm');
const {generateKeyPairSync,createHash,sign,webcrypto}=require('node:crypto');
const {startAdditionalPhoneSession}=require('../shared/additional-phone-session.cjs');
const {createAdditionalPhoneStore}=require('../shared/additional-phone-store.cjs');
const {createAdditionalPhoneServer}=require('../shared/additional-phone-server.cjs');
const {signedBytes}=require('../shared/additional-phone-proof.cjs');
async function fixture(confirmCandidate=async()=>true,simulated=false){
 const desktop=generateKeyPairSync('ed25519'),existing=generateKeyPairSync('ed25519'),phone=generateKeyPairSync('ed25519');
 const browser=await webcrypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
 const raw=key=>Buffer.from(key.export({format:'jwk'}).x,'base64url').toString('base64');
 const authority={version:1,purpose:'keyless-local-add-phone-enrollment-v1',appId:'web-demo',origin:'http://localhost:4000',desktopDeviceId:'fixture',publicKey:desktop.publicKey.export({type:'spki',format:'pem'}),publicKeyFingerprintSha256Spki:createHash('sha256').update(desktop.publicKey.export({type:'spki',format:'der'})).digest('hex')};
 const registeredBrowser={clientId:'browser',origin:authority.origin,publicKeyJwk:await webcrypto.subtle.exportKey('jwk',browser.publicKey)};
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-add-http-'));fs.writeFileSync(path.join(dir,'trusted-phone-keys.json'),JSON.stringify({version:1,credentials:[{credentialId:'existing',publicKey:raw(existing.publicKey)}]}));const store=createAdditionalPhoneStore(dir);
 const candidate={credentialId:'new-phone',publicKey:raw(phone.publicKey)};
 const session=startAdditionalPhoneSession({authority,privateKey:desktop.privateKey,registeredBrowser,store,authorizingCredentialId:'existing',candidate,confirmCandidate});
 const context=session.publicContext.context;
 const response=(role,key)=>({type:'keyless-add-phone-response-v1',role,transactionId:context.transactionId,candidate,authorizingCredentialId:context.authorizingCredentialId,signature:sign(null,signedBytes(role,context,candidate),key).toString('base64')});
 const body={clientId:registeredBrowser.clientId,phoneResponse:response('phone',phone.privateKey),existingPhoneResponse:response('existing-phone',existing.privateKey),browserSignature:Buffer.from(await webcrypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},browser.privateKey,signedBytes('browser',context,candidate))).toString('base64'),code:session.setup.code};
 const server=createAdditionalPhoneServer(simulated?{...session,publicContext:{...session.publicContext,fixturePhoneResponse:body.phoneResponse}}:session,{phone:'<svg/>',existingPhone:'<svg/>'},{rehearsal:true,fixturePhone:simulated});await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const fetchLocal=(route,options={})=>new Promise((resolve,reject)=>{const req=http.request({hostname:'127.0.0.1',port:server.address().port,path:route,method:options.method||'GET',headers:{host:'localhost:4000',...options.headers}},res=>{const chunks=[];res.on('data',chunk=>chunks.push(chunk));res.on('end',()=>resolve(new Response(Buffer.concat(chunks),{status:res.statusCode,headers:Object.fromEntries(Object.entries(res.headers).map(([k,v])=>[k,Array.isArray(v)?v.join(', '):v]))})));});req.on('error',reject);req.end(options.body);});
 const page=await fetchLocal('/keyless-add-phone'),cookie=page.headers.get('set-cookie').split(';')[0];
 const post=(data=body,headers={})=>fetchLocal('/keyless-add-phone/respond',{method:'POST',headers:{cookie,origin:authority.origin,'content-type':'application/json',...headers},body:JSON.stringify(data)});
 return {session,store,body,post,fetchLocal,cookie,browser,registeredBrowser,close:()=>{session.cancel();server.closeAllConnections();return new Promise(resolve=>server.close(resolve));}};
}
(async()=>{
 for(const [name,change,headers] of [
 ['missing trusted phone',b=>({...b,existingPhoneResponse:undefined}),{}],['swapped phones',b=>({...b,phoneResponse:b.existingPhoneResponse,existingPhoneResponse:b.phoneResponse}),{}],
 ['forged existing approval',b=>({...b,existingPhoneResponse:{...b.existingPhoneResponse,signature:Buffer.alloc(64).toString('base64')}}),{}],
 ['wrong candidate',b=>({...b,phoneResponse:{...b.phoneResponse,candidate:{...b.phoneResponse.candidate,credentialId:'another'}}}),{}],
 ['no browser proof',b=>({...b,browserSignature:undefined}),{}],['wrong browser ID',b=>({...b,clientId:'another'}),{}],
 ['missing cookie',b=>b,{cookie:''}],['wrong origin',b=>b,{origin:'http://evil.test'}]
 ]){const f=await fixture();try{assert(!(await f.post(change(f.body),headers)).ok,name);assert.equal(f.store.snapshot().credentials.length,1);assert.equal((await f.post()).status,200);}finally{await f.close();}}
 let f=await fixture();try{const results=await Promise.all([f.post(),f.post()]);assert.equal(results.filter(r=>r.ok).length,1);assert.equal(f.store.snapshot().credentials.length,2);assert(!(await f.post()).ok);}finally{await f.close();}
 f=await fixture(async()=>false);try{assert(!(await f.post()).ok);assert.equal(f.store.snapshot().credentials.length,1);}finally{await f.close();}
 console.log('PASS: actual HTTP rejects missing/swapped/forged approvals, changed candidate, wrong browser/origin/cookie; genuine addition persists once, replay and local refusal fail.');
 f=await fixture(async()=>true,true);try{
  const html=await (await f.fetchLocal('/keyless-add-phone')).text();assert(html.includes('Simulated new phone (rehearsal only)'));
  let click,reads=0,signs=0,exports=0;
  const ids=['status','approve','qr','existing-qr','candidate','response','existing-response','code'];const elements=Object.fromEntries(ids.map(id=>[id,{value:'',textContent:'',disabled:true,addEventListener:(_,fn)=>click=fn}]));
  elements.response.value='';elements['existing-response'].value=JSON.stringify(f.body.existingPhoneResponse);elements.code.value=f.body.code;
  const record={...f.registeredBrowser,privateKey:f.browser.privateKey};const db={close(){},transaction(name,mode){assert.equal(name,'client');assert.equal(mode,'readonly');reads++;return {objectStore:()=>({get:()=>{const r={result:record};queueMicrotask(()=>r.onsuccess());return r;}})};}};
  const indexedDB={databases:async()=>[{name:'keyless-browser-agent-v1'}],open:()=>{const r={result:db};queueMicrotask(()=>r.onsuccess());return r;}};
  const subtle={importKey:webcrypto.subtle.importKey.bind(webcrypto.subtle),digest:webcrypto.subtle.digest.bind(webcrypto.subtle),exportKey:async(format,key)=>{assert.equal(key.type,'public');exports++;return webcrypto.subtle.exportKey(format,key);},sign:async(algorithm,key,data)=>{assert.equal(key,f.browser.privateKey);assert.equal(key.extractable,false);signs++;return webcrypto.subtle.sign(algorithm,key,data);}};
  const script=await (await f.fetchLocal('/keyless-add-phone/client.js')).text();
  vm.runInNewContext(script,{document:{getElementById:id=>elements[id]},location:{origin:'http://localhost:4000'},indexedDB,crypto:{subtle},CryptoKey:f.browser.privateKey.constructor,TextEncoder,Date,Uint8Array,btoa:text=>Buffer.from(text,'binary').toString('base64'),fetch:(route,options={})=>f.fetchLocal(route,{...options,headers:{cookie:f.cookie,origin:'http://localhost:4000',...options.headers}})});
  for(let i=0;i<100&&elements.approve.disabled;i++)await new Promise(resolve=>setTimeout(resolve,5));assert.equal(elements.approve.disabled,false,elements.status.textContent);
  await click();assert(elements.status.textContent.startsWith('PASS:'),elements.status.textContent);assert.equal(f.store.snapshot().credentials.length,2);assert.equal(signs,1);assert.equal(reads,1);assert.equal(exports,1);
  console.log('PASS: actual two-phone browser script reads saved key without mutation, exports public key only, signs with non-exportable private key and completes HTTP addition.');
 }finally{await f.close();}
 console.log('Scope: generated identities, simulated DOM/IndexedDB, real WebCrypto/HTTP and temporary trust files; no live deployment.');
})().catch(error=>{console.error(error);process.exitCode=1;});
