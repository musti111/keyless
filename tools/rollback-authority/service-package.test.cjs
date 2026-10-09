'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),c=require('node:crypto');
const {spawnSync}=require('node:child_process'),{initializeFixture}=require('./authority.cjs'),{servicePreflight}=require('./service-preflight.cjs'),{buildServicePackage}=require('./build-service-package.cjs'),p=require('./protocol.cjs');
function fixture(){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-package-')),keys=c.generateKeyPairSync('ed25519'),desktop=c.generateKeyPairSync('ed25519'),pub=k=>k.export({type:'spki',format:'pem'});
 const configFile=path.join(root,'public.json'),keyFile=path.join(root,'key.pem'),databaseFile=path.join(root,'authority.sqlite');
 const config={type:'keyless-authority-config-candidate-v1',audience:'fixture:packaged',scope:'fixture:account',endpoint:'https://authority.example.test/rpc',publicKey:pub(keys.publicKey)};
 fs.writeFileSync(configFile,JSON.stringify(config));fs.writeFileSync(keyFile,keys.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
 const document=JSON.stringify({version:1,credentials:[]});
 initializeFixture(databaseFile,{audience:config.audience,scope:config.scope,clientId:'fixture-desktop',clientKey:pub(desktop.publicKey),issuerKey:pub(desktop.publicKey),revision:p.hash(document),recoveryPolicy:{document}});
 return{root,config,configFile,keyFile,databaseFile};
}
test('private-test package contains only allowlisted runtime code and loads outside repo',()=>{
 const f=fixture(),destination=path.join(f.root,'package');const result=buildServicePackage(destination);
 assert.equal(result.files,15);const manifest=JSON.parse(fs.readFileSync(path.join(destination,'manifest.json')));
 for(const item of manifest.files){assert(!/\.pem$|\.sqlite$|\.env|node_modules/.test(item.path));assert.equal(p.hash(fs.readFileSync(path.join(destination,item.path))),item.sha256);}
 const env={...process.env};delete env.KEYLESS_TEST_REPO;
 const run=spawnSync(process.execPath,[path.join(destination,'tools/rollback-authority/service-preflight.cjs'),f.configFile,f.keyFile,f.databaseFile],{cwd:f.root,env,encoding:'utf8'});
 assert.equal(run.status,0,run.stderr);assert.equal(JSON.parse(run.stdout).status,'private-test-preflight-passed');
 const load=spawnSync(process.execPath,['-e',"require('./tools/rollback-authority/lifecycle-verifier.cjs');require('./tools/rollback-authority/recovery-verifier.cjs');require('./tools/rollback-authority/revocation-verifier.cjs')"],{cwd:destination,env,encoding:'utf8'});
 assert.equal(load.status,0,load.stderr);assert.throws(()=>buildServicePackage(destination),/new absolute/);
});
test('service preflight rejects wrong keys and missing databases without creating state',()=>{
 const f=fixture();assert.equal(servicePreflight(f).generation,0);
 const missing=path.join(f.root,'missing.sqlite');assert.throws(()=>servicePreflight({...f,databaseFile:missing}));assert(!fs.existsSync(missing));
 fs.writeFileSync(f.keyFile,c.generateKeyPairSync('ed25519').privateKey.export({type:'pkcs8',format:'pem'}));assert.throws(()=>servicePreflight(f),/does not match/);
});
test('service preflight rejects a configuration for another account',()=>{
 const f=fixture();fs.writeFileSync(f.configFile,JSON.stringify({...f.config,scope:'fixture:other'}));assert.throws(()=>servicePreflight(f),/scope required/);
});

test('startup preflight permits consistent pending state but refuses corrupted pending data',()=>{
 const f=fixture(),{DatabaseSync}=require('node:sqlite'),db=new DatabaseSync(f.databaseFile);
 try{
  const row=db.prepare('SELECT state,policy FROM anchors').get(),state=JSON.parse(row.state),policy=JSON.parse(row.policy);
  const nextDocument=JSON.stringify({version:1,credentials:[],recovery:[]});
  const pending={...state,phase:'pending',transactionId:'fixture-pending',bundleHash:'a'.repeat(64),nextRevision:p.hash(nextDocument),nextPolicy:{...policy,document:nextDocument}};
  db.prepare('UPDATE anchors SET state=?').run(JSON.stringify(pending));
  assert.throws(()=>servicePreflight(f),/reconciliation/);
  assert.equal(servicePreflight({...f,allowPending:true}).phase,'pending');
  db.prepare('UPDATE anchors SET state=?').run(JSON.stringify({...pending,nextRevision:'b'.repeat(64)}));
  assert.throws(()=>servicePreflight({...f,allowPending:true}),/reconciliation/);
 }finally{db.close();}
});
