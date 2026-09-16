'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const {generateKeyPairSync,createHash,sign,webcrypto}=require('node:crypto');
const {startBrowserSession}=require('../shared/browser-rehearsal-session.cjs');
const {createBrowserTestServer}=require('../shared/browser-test-server.cjs');
const {signedBytes}=require('../shared/enrollment-proof.cjs');
async function fixture(confirmCandidate=async()=>true,options={}){
 const desktop=generateKeyPairSync('ed25519'),phone=generateKeyPairSync('ed25519');
 const browser=await webcrypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
 const publicKeyJwk=await webcrypto.subtle.exportKey('jwk',browser.publicKey);
 const authority={version:1,purpose:'keyless-local-first-phone-enrollment-v1',appId:'web-demo',origin:'http://localhost:4000',desktopDeviceId:'fixture',
 publicKey:desktop.publicKey.export({type:'spki',format:'pem'}),publicKeyFingerprintSha256Spki:createHash('sha256').update(desktop.publicKey.export({type:'spki',format:'der'})).digest('hex')};
 const registeredBrowser={version:1,clientId:'fixture-browser',origin:authority.origin,publicKeyJwk};
 const session=startBrowserSession({authority,privateKey:desktop.privateKey,registeredBrowser,confirmCandidate,trustDirectory:options.trustDirectory});
 const candidate={credentialId:'fixture-phone',publicKey:Buffer.from(phone.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
 const response={type:'keyless-enrollment-phone-response-v1',transactionId:session.request.context.transactionId,candidate,
 phoneSignature:sign(null,signedBytes('phone',session.request.context,candidate),phone.privateKey).toString('base64')};
 const signature=Buffer.from(await webcrypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},browser.privateKey,signedBytes('browser',session.request.context,candidate))).toString('base64');
 const body={clientId:registeredBrowser.clientId,response,browserSignature:signature,code:session.setup.code};
 const server=createBrowserTestServer(session,'<svg xmlns="http://www.w3.org/2000/svg"/>',{live:!!options.live});await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const url='http://127.0.0.1:'+server.address().port;
 const fetchLocal=(route,options={})=>new Promise((resolve,reject)=>{
   const req=require('node:http').request(url+route,{method:options.method||'GET',headers:{host:'localhost:4000',...options.headers}},res=>{
     const chunks=[];res.on('data',chunk=>chunks.push(chunk));res.on('end',()=>resolve(new Response(Buffer.concat(chunks),{status:res.statusCode,headers:Object.fromEntries(Object.entries(res.headers).map(([key,value])=>[key,Array.isArray(value)?value.join(', '):value]))})));
   });req.on('error',reject);req.end(options.body);
 });
 const base=options.live?'/keyless-enrollment':'/keyless-enrollment-test';
 const page=await fetchLocal(base);const cookie=page.headers.get('set-cookie').split(';')[0];
 const post=(data=body,headers={})=>fetchLocal(base+'/respond',{method:'POST',headers:{origin:authority.origin,'content-type':'application/json',cookie,...headers},body:JSON.stringify(data)});
 return {session,browser,registeredBrowser,response,body,post,fetchLocal,cookie,close:()=>{session.cancel();server.closeAllConnections();return new Promise(resolve=>server.close(resolve));}};
}
(async()=>{
 const directory=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'keyless-live-adapter-test-'));
 const live=await fixture(async()=>true,{live:true,trustDirectory:directory});
 try {
  const page=await live.fetchLocal('/keyless-enrollment');const html=await page.text();
  assert(html.includes('Set up your first phone'));assert(!html.includes('disposable'));
  const script=await (await live.fetchLocal('/keyless-enrollment/client.js')).text();
  assert(script.includes("const base='/keyless-enrollment'"));assert(script.includes('Phone enrollment saved.'));
  assert.equal((await live.post()).status,200);
  const target=path.join(directory,'trusted-phone-keys.json');const original=fs.readFileSync(target,'utf8');
  assert.deepEqual(JSON.parse(original),{version:1,credentials:[live.response.candidate]});
  await assert.rejects(fixture(async()=>true,{live:true,trustDirectory:directory}),/unavailable/);
  assert.equal(fs.readFileSync(target,'utf8'),original);
 } finally {await live.close();}
 const refusedDir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'keyless-live-refused-'));
 const refused=await fixture(async()=>false,{live:true,trustDirectory:refusedDir});
 try{assert.equal((await refused.post()).status,400);assert.deepEqual(fs.readdirSync(refusedDir),[]);}finally{await refused.close();}
 console.log('PASS: live route persists only verified first-phone trust in supplied fixture directory, preserves existing pins and writes nothing on refusal.');

 for(const [name,change,headers] of [
  ['spoofed Origin only',b=>({response:b.response,code:b.code}),{}],
  ['wrong browser ID',b=>({...b,clientId:'other'}),{}],
  ['fake browser signature',b=>({...b,browserSignature:Buffer.alloc(64).toString('base64')}),{}],
  ['tampered phone candidate',b=>({...b,response:{...b.response,candidate:{...b.response.candidate,credentialId:'other'}}}),{}],
  ['wrong Origin',b=>b,{origin:'http://evil.test'}],['missing cookie',b=>b,{cookie:''}],
 ]){
  const f=await fixture();try{assert(!(await f.post(change(f.body),headers)).ok,name);assert.deepEqual(fs.readdirSync(f.session.directory),[]);assert.equal((await f.post()).status,200);}finally{await f.close();}
 }
 console.log('PASS: actual HTTP rejects Origin-only requests, wrong client ID, forged browser signature, tampering, wrong Origin and missing cookie; genuine controls succeed.');
 let f=await fixture();try{const results=await Promise.all([f.post(),f.post()]);assert.equal(results.filter(r=>r.status===200).length,1);assert(!(await f.post()).ok);}finally{await f.close();}
 f=await fixture(async()=>false);try{assert(!(await f.post()).ok);assert.deepEqual(fs.readdirSync(f.session.directory),[]);}finally{await f.close();}
 console.log('PASS: concurrent submissions enroll once; replay and local refusal do not enroll.');

 f=await fixture();try{
  let reads=0,privateSigns=0,publicExports=0,click;
  const elements=Object.fromEntries(['status','approve','qr','response','code'].map(id=>[id,{textContent:'',value:'',disabled:true,addEventListener:(_,handler)=>click=handler}]));
  elements.response.value=JSON.stringify(f.response);elements.code.value=f.session.setup.code;
  const stored={...f.registeredBrowser,privateKey:f.browser.privateKey};
  const db={close(){},transaction(name,mode){assert.equal(name,'client');assert.equal(mode,'readonly');reads++;return {objectStore:()=>({get:key=>{assert.equal(key,'active');const req={result:stored};setTimeout(()=>req.onsuccess(),0);return req;}})};}};
  const indexedDB={databases:async()=>[{name:'keyless-browser-agent-v1'}],open:()=>{const req={result:db};setTimeout(()=>req.onsuccess(),0);return req;}};
  const subtle={importKey:webcrypto.subtle.importKey.bind(webcrypto.subtle),digest:webcrypto.subtle.digest.bind(webcrypto.subtle),
    exportKey:async(format,key)=>{assert.equal(key.type,'public');publicExports++;return webcrypto.subtle.exportKey(format,key);},
    sign:async(algorithm,key,bytes)=>{assert.equal(key,f.browser.privateKey);assert.equal(key.extractable,false);privateSigns++;return webcrypto.subtle.sign(algorithm,key,bytes);}};
  const fetchBrowser=(route,options={})=>f.fetchLocal(route,{...options,headers:{cookie:f.cookie,...(options.method==='POST'?{origin:'http://localhost:4000'}:{}),...options.headers}});
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../browser-client.js'),'utf8'),{
    document:{getElementById:id=>elements[id]},location:{origin:'http://localhost:4000'},indexedDB,crypto:{subtle},CryptoKey:f.browser.privateKey.constructor,
    TextEncoder,Uint8Array,fetch:fetchBrowser,btoa:s=>Buffer.from(s,'binary').toString('base64'),setTimeout});
  const deadline=Date.now()+3000;while(elements.approve.disabled&&Date.now()<deadline)await new Promise(resolve=>setTimeout(resolve,5));
  assert.equal(elements.approve.disabled,false,elements.status.textContent);await click();
  assert(elements.status.textContent.startsWith('PASS:'),elements.status.textContent);assert.equal(reads,1);assert.equal(privateSigns,1);assert.equal(publicExports,1);
  assert.equal(JSON.parse(fs.readFileSync(path.join(f.session.directory,'trusted-phone-keys.json'),'utf8')).credentials[0].credentialId,'fixture-phone');
 }finally{await f.close();}
 console.log('PASS: actual browser page script reads existing IndexedDB record read-only, signs with its non-exportable key, exports only the public key, and completes the HTTP test.');
 console.log('Scope: fixture identities and simulated DOM/IndexedDB with real WebCrypto and HTTP. Physical Chrome profile and phone check still required.');
})().catch(error=>{console.error(error);process.exitCode=1;});
