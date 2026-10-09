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
