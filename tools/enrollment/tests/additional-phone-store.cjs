'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {createAdditionalPhoneStore}=require('../shared/additional-phone-store.cjs');
const identity=n=>({credentialId:'fixture-'+n,publicKey:Buffer.alloc(32,n).toString('base64')});
if(process.argv[2]==='worker'){
 try{createAdditionalPhoneStore(process.argv[3]).append(identity(Number(process.argv[5])),process.argv[4]);process.exitCode=0;}catch{process.exitCode=2;}
}else (async()=>{
 const make=()=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-add-store-'));const file=path.join(dir,'trusted-phone-keys.json');const content=JSON.stringify({version:1,credentials:[identity(1),identity(2)]});fs.writeFileSync(file,content);return {dir,file,content,store:createAdditionalPhoneStore(dir)};};
 let f=make();const snapshot=f.store.snapshot();assert(Object.isFrozen(snapshot.credentials[0]));
 const result=f.store.append({...identity(3),secret:'must not be serialized'},snapshot.revision);
 assert.equal(result.status,'added');assert.deepEqual(JSON.parse(fs.readFileSync(f.file)).credentials,[identity(1),identity(2),identity(3)]);
 assert(!fs.readFileSync(f.file,'utf8').includes('secret'));
 const saved=fs.readFileSync(f.file,'utf8');
 assert.throws(()=>f.store.append(identity(4),snapshot.revision),/Trust changed/);
 for(const candidate of [identity(3),{...identity(4),credentialId:'fixture-1'},{...identity(4),publicKey:identity(2).publicKey}])assert.throws(()=>f.store.append(candidate,result.revision),/already trusted|conflicts/);
 assert.equal(fs.readFileSync(f.file,'utf8'),saved);
 console.log('PASS: existing identities preserved; duplicate key/credential and stale approval rejected; only public candidate fields saved.');
 for(const bad of ['', '{}', '{', JSON.stringify({version:1,credentials:[]}),JSON.stringify({version:1,credentials:[identity(1),identity(1)]})]){
  f=make();fs.writeFileSync(f.file,bad);assert.throws(()=>f.store.snapshot());assert.throws(()=>f.store.append(identity(3),'0'.repeat(64)));assert.equal(fs.readFileSync(f.file,'utf8'),bad);
 }
 f=make();fs.unlinkSync(f.file);assert.throws(()=>f.store.snapshot());assert.throws(()=>f.store.append(identity(3),'0'.repeat(64)));assert(!fs.existsSync(f.file));
 f=make();const before=f.store.snapshot();fs.writeFileSync(path.join(f.dir,'.phone-trust-update.lock'),'another writer');assert.throws(()=>f.store.append(identity(3),before.revision),{code:'EEXIST'});assert.equal(fs.readFileSync(f.file,'utf8'),f.content);assert.equal(fs.readFileSync(path.join(f.dir,'.phone-trust-update.lock'),'utf8'),'another writer');
 console.log('PASS: corrupt, missing or empty trust refuses additions; another writer lock is preserved.');
 f=make();const revision=f.store.snapshot().revision;
 const results=await Promise.all([3,4,5,6,7,8].map(n=>new Promise((resolve,reject)=>{const child=spawn(process.execPath,[__filename,'worker',f.dir,revision,String(n)],{stdio:'ignore'});child.on('error',reject);child.on('exit',resolve);})));
 assert.equal(results.filter(code=>code===0).length,1);assert(results.every(code=>code===0||code===2));
 const credentials=JSON.parse(fs.readFileSync(f.file,'utf8')).credentials;assert.equal(credentials.length,3);assert.deepEqual(credentials.slice(0,2),[identity(1),identity(2)]);
 assert.deepEqual(fs.readdirSync(f.dir),['trusted-phone-keys.json']);
 console.log('PASS: six competing processes with the same approved revision append exactly one phone without losing prior trust.');
 console.log('Scope: storage primitive only, generated public fixtures and temporary directories; no authorization route or live trust changes.');
})().catch(error=>{console.error(error);process.exitCode=1;});
