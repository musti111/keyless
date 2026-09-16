'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const {createRequire}=require('node:module'),{generateKeyPairSync,createHash}=require('node:crypto');
const local=createRequire(require('node:path').resolve(process.env.KEYLESS_TEST_DEPENDENCY_ROOT||require('node:path').resolve(__dirname,'../../..'),'mobile/package.json')),ts=local('typescript');
const code=ts.transpileModule(fs.readFileSync(path.join(__dirname,'../../../mobile/src/crypto/enrollment-authority.ts'),'utf8'),
 {compilerOptions:{module:ts.ModuleKind.CommonJS,esModuleInterop:true,target:ts.ScriptTarget.ES2022}}).outputText;
const desktop=generateKeyPairSync('ed25519');
const authority={desktopDeviceId:'fixture',appId:'web-demo',origin:'http://localhost:4000',
 publicKey:Buffer.from(desktop.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
const fingerprint=createHash('sha256').update(desktop.publicKey.export({type:'spki',format:'der'})).digest('hex');
function fixture(){
 let stored=null,writes=0,fail=false;const exports={};
 vm.runInNewContext(code,{exports,URL,require:id=>{
  if(id==='expo-secure-store')return {WHEN_UNLOCKED_THIS_DEVICE_ONLY:'device-only',getItemAsync:async()=>stored,
   setItemAsync:async(key,value,options)=>{assert.equal(key,'keyless_local_enrollment_authority_v1');assert.equal(options.keychainAccessible,'device-only');if(fail)throw Error('storage failure');stored=value;writes++;}};
  if(id==='expo-crypto')return {CryptoCryptoDigestAlgorithm:{SHA256:'SHA-256'},CryptoDigestAlgorithm:{SHA256:'SHA-256'},digest:async(_,bytes)=>Uint8Array.from(createHash('sha256').update(bytes).digest()).buffer};
  if(id==='base64-js')return local(id);
  if(id==='./enrollment-request')return {reviewEnrollmentRequest:(request,pin)=>({request,pin})};throw Error(id);
 }});return {api:exports,stored:()=>stored,writes:()=>writes,set:value=>stored=value,fail:()=>fail=true};
}
(async()=>{
 let f=fixture();assert.equal(await f.api.desktopAuthorityFingerprint(authority),fingerprint);
 await assert.rejects(f.api.reviewPinnedEnrollmentRequest('{}'));assert.equal(f.writes(),0);
 await assert.rejects(f.api.provisionEnrollmentAuthority(authority,'0'.repeat(64)));assert.equal(f.writes(),0);
 await f.api.provisionEnrollmentAuthority({...authority,privateKey:'NEVER-SAVE'},fingerprint);
 assert.equal(f.writes(),1);assert(!f.stored().includes('NEVER-SAVE'));
 const before=f.stored();await assert.rejects(f.api.provisionEnrollmentAuthority(authority,fingerprint));assert.equal(f.stored(),before);
 assert.equal((await f.api.reviewPinnedEnrollmentRequest('request')).pin.publicKey,authority.publicKey);
 console.log('PASS: fingerprint matches Node SPKI hash; missing pin and mismatched fingerprint refused; successful pin persists only projected public fields and cannot be replaced.');
 f=fixture();const results=await Promise.allSettled(Array.from({length:5},()=>f.api.provisionEnrollmentAuthority(authority,fingerprint)));
 assert.equal(results.filter(item=>item.status==='fulfilled').length,1);assert.equal(f.writes(),1);
 for(const malformed of ['', 'bad-json',JSON.stringify({version:1,authority,fingerprintSha256Spki:'0'.repeat(64)})]){
  f=fixture();f.set(malformed);await assert.rejects(f.api.loadEnrollmentAuthority());await assert.rejects(f.api.provisionEnrollmentAuthority(authority,fingerprint));assert.equal(f.stored(),malformed);
 }
 f=fixture();f.fail();await assert.rejects(f.api.provisionEnrollmentAuthority(authority,fingerprint));assert.equal(f.stored(),null);
 console.log('PASS: concurrent calls save once; malformed or inconsistent saved state blocks review/replacement; storage failure never reports success.');
 console.log('Scope: actual mobile store with mocked SecureStore/Crypto, independent Node fingerprint control. No device pin installed; single-runtime serialization only.');
})().catch(error=>{console.error(error);process.exitCode=1;});
