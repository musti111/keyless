'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),https=require('node:https'),c=require('node:crypto');
const {execFileSync}=require('node:child_process'),{serveTlsAuthority}=require('./tls-server.cjs'),{initializeFixture,openAuthority}=require('./authority.cjs'),p=require('./protocol.cjs');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-tls-')),keyFile=path.join(root,'tls.pem'),certFile=path.join(root,'tls.crt');
const openssl=process.env.KEYLESS_TEST_OPENSSL||(process.platform==='win32'?'C:/Program Files/Git/usr/bin/openssl.exe':'openssl');
execFileSync(openssl,['req','-x509','-newkey','rsa:2048','-nodes','-keyout',keyFile,'-out',certFile,'-days','1','-subj','/CN=authority.example.test','-addext','subjectAltName=DNS:authority.example.test'],{stdio:'ignore',timeout:15000});
const cert=fs.readFileSync(certFile),key=fs.readFileSync(keyFile),token=c.randomBytes(32).toString('hex');
async function fixture(limit=60){
 const signer=c.generateKeyPairSync('ed25519'),desktop=c.generateKeyPairSync('ed25519'),pem=k=>k.export({type:'spki',format:'pem'}),filename=path.join(root,c.randomUUID()+'.sqlite');
 const scope='fixture:tls',audience='fixture:tls-authority',clientId='fixture-desktop';
 initializeFixture(filename,{scope,audience,clientId,clientKey:pem(desktop.publicKey),issuerKey:pem(desktop.publicKey),revision:p.hash('fixture')});
 const authority=openAuthority(filename,signer.privateKey),server=await serveTlsAuthority({authority,key,cert,hostname:'authority.example.test',accessToken:token,requestsPerMinute:limit});
 function request(overrides={}){
  const envelope=p.request(desktop.privateKey,audience,clientId,'read',{scope});
  return new Promise((resolve,reject)=>{
   const req=https.request({hostname:'authority.example.test',servername:'authority.example.test',port:server.address().port,path:'/rpc',method:'POST',ca:overrides.untrusted?undefined:cert,
    lookup:(_,options,cb)=>options.all?cb(null,[{address:'127.0.0.1',family:4}]):cb(null,'127.0.0.1',4),
    headers:{Host:'authority.example.test','Content-Type':'application/json',Authorization:'Bearer '+token,...overrides.headers}},res=>{
     const chunks=[];res.on('data',chunk=>chunks.push(chunk));res.on('end',()=>resolve({status:res.statusCode,reply:JSON.parse(Buffer.concat(chunks)),envelope}));
    });req.on('error',reject);req.setTimeout(5000,()=>req.destroy(Error('Timeout')));req.end(overrides.body||JSON.stringify(envelope));
  });
 }
 return{request,signer,close:async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));authority.close();}};
}
test('TLS endpoint validates certificate and returns a verifiable authority response',async()=>{
 const f=await fixture();try{const r=await f.request();assert.equal(r.status,200);assert.equal(p.response(r.reply,f.signer.publicKey,r.envelope).scope,'fixture:tls');await assert.rejects(f.request({untrusted:true}));}finally{await f.close();}
});
test('TLS endpoint rejects missing access, wrong host, browser origins and oversized requests',async()=>{
 const f=await fixture();try{
  for(const [headers,status]of [[{Authorization:''},401],[{Host:'other.example.test'},400],[{Origin:'https://example.test'},400],[{'Content-Type':'text/plain'},400]])assert.equal((await f.request({headers})).status,status);
  assert.equal((await f.request({body:'x'.repeat(17000)})).status,413);
 }finally{await f.close();}
});
test('TLS endpoint applies a bounded global private-test request budget',async()=>{
 const f=await fixture(2);try{assert.equal((await f.request()).status,200);assert.equal((await f.request()).status,200);assert.equal((await f.request()).status,429);}finally{await f.close();}
});

test('packaged service provisions disposable identities and restarts without losing replay history',async()=>{
 const {buildServicePackage}=require('./build-service-package.cjs'),{spawn}=require('node:child_process');
 const destination=path.join(root,'runtime');buildServicePackage(destination);
 const runtime=path.join(destination,'tools/rollback-authority'),directory=path.join(root,'provisioned');
 require(path.join(runtime,'provision-test-service.cjs')).provisionTestService(directory,'https://authority.example.test/rpc');
 assert.throws(()=>require(path.join(runtime,'provision-test-service.cjs')).provisionTestService(directory,'https://authority.example.test/rpc'));
 const spec={configFile:path.join(directory,'public-config.json'),keyFile:path.join(directory,'service-key.pem'),databaseFile:path.join(directory,'authority.sqlite'),tlsKeyFile:keyFile,tlsCertFile:certFile,accessTokenFile:path.join(directory,'access-token.txt')};
 const specFile=path.join(root,'runtime-spec.json');fs.writeFileSync(specFile,JSON.stringify(spec));
 const config=JSON.parse(fs.readFileSync(spec.configFile)),identity=JSON.parse(fs.readFileSync(path.join(directory,'test-client-private.json'))),access=fs.readFileSync(spec.accessTokenFile,'utf8');
 async function launch(){
  const child=spawn(process.execPath,[path.join(runtime,'start-test-service.cjs'),specFile],{cwd:root,stdio:['ignore','pipe','pipe']});
  const info=await new Promise((resolve,reject)=>{let output='',errors='';const timer=setTimeout(()=>{child.kill();reject(Error('Startup timed out'));},10000);
   child.stderr.on('data',part=>{errors+=part;});child.once('error',error=>{clearTimeout(timer);reject(error);});child.once('exit',code=>{clearTimeout(timer);reject(Error('Early exit '+code+' '+errors));});
   child.stdout.on('data',part=>{output+=part;if(output.includes('\n')){clearTimeout(timer);try{assert(!output.includes(access));assert(!output.includes('PRIVATE KEY'));resolve(JSON.parse(output.trim()));}catch(error){child.kill();reject(error);}}});
  });
  return{info,stop:()=>new Promise(resolve=>{child.once('exit',resolve);child.kill('SIGTERM');})};
 }
 function post(port,envelope){return new Promise((resolve,reject)=>{
  const req=https.request({hostname:'127.0.0.1',servername:'authority.example.test',port,path:'/rpc',method:'POST',ca:cert,headers:{Host:'authority.example.test','Content-Type':'application/json',Authorization:'Bearer '+access}},res=>{let body='';res.on('data',part=>body+=part);res.on('end',()=>resolve({status:res.statusCode,body:JSON.parse(body)}));});req.on('error',reject);req.end(JSON.stringify(envelope));
 });}
 let running=await launch();
 try{
  const request=p.request(c.createPrivateKey(identity.desktopPrivateKey),config.audience,identity.clientId,'read',{scope:config.scope});
  const first=await post(running.info.port,request);assert.equal(first.status,200);assert.equal(p.response(first.body,config.publicKey,request).generation,0);
  await running.stop();running=await launch();
  assert.equal((await post(running.info.port,request)).status,400);
  assert.equal((await post(running.info.port,p.request(c.createPrivateKey(identity.desktopPrivateKey),config.audience,identity.clientId,'read',{scope:config.scope}))).status,200);
 }finally{await running.stop();}
});

test('startup rejects invalid TLS identity and mismatched service keys before listening',async()=>{
 const directory=path.join(root,'invalid-start');require('./provision-test-service.cjs').provisionTestService(directory,'https://other.example.test/rpc');
 const {startTestService}=require('./start-test-service.cjs');
 const spec={configFile:path.join(directory,'public-config.json'),keyFile:path.join(directory,'service-key.pem'),databaseFile:path.join(directory,'authority.sqlite'),tlsKeyFile:keyFile,tlsCertFile:certFile,accessTokenFile:path.join(directory,'access-token.txt')};
 await assert.rejects(startTestService(spec),/TLS certificate/);
 fs.writeFileSync(spec.keyFile,c.generateKeyPairSync('ed25519').privateKey.export({type:'pkcs8',format:'pem'}));
 await assert.rejects(startTestService(spec),/does not match/);
});
