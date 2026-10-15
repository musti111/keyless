const {test}=require('node:test'),assert=require('node:assert/strict'),c=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),vm=require('node:vm'),{createRequire}=require('node:module');
const {createPlan,completePlan,applyPlan}=require('./physical-recovery-setup.cjs'),{initializeFixture,openAuthority}=require('./authority.cjs'),p=require('./protocol.cjs');
const repo=process.env.KEYLESS_TEST_REPO||require('./repo-path.cjs'),local=createRequire(path.join(repo,'mobile/package.json')),ts=local('typescript'),nacl=local('tweetnacl'),b64=local('base64-js');
function fixture(options={}){
 const desktop=c.generateKeyPairSync('ed25519'),browser=c.generateKeyPairSync('ec',{namedCurve:'prime256v1'}),service=c.generateKeyPairSync('ed25519'),phone=nacl.sign.keyPair(),publicKey=b64.fromByteArray(phone.publicKey),privateKey=b64.fromByteArray(phone.secretKey);
 const config={scope:'fixture:fab35dd0-7321-46e5-8b0e-f3ebb103faf1',audience:'fixture:a09b0e2b-e04f-4ccb-a206-3803b9737a39',publicKey:service.publicKey.export({type:'spki',format:'pem'})};
 const client={credentialId:'fixture-physical-phone',clientId:'test-client',application:{appId:'fixture-browser-signin',origin:'https://keyless-authority-test.onrender.com',desktopDeviceId:'fixture-computer'},desktopPrivateKey:desktop.privateKey.export({type:'pkcs8',format:'pem'}),browserPrivateKey:browser.privateKey.export({type:'pkcs8',format:'pem'})};
 const state={scope:config.scope,phase:'active',generation:0,revision:p.hash(JSON.stringify({version:1,credentials:[{credentialId:client.credentialId,publicKey}]}))};
 const {plan,code}=createPlan(config,client,publicKey,state),events=[];let secret,clock=Date.now(),review;
 let source=fs.readFileSync(path.join(__dirname,'../../mobile/src/crypto/hostedRecoverySetup.ts'),'utf8');
 source=source.replace(/const loadEnrollmentAuthority =[^\n]+/,'const loadEnrollmentAuthority = async () => ('+JSON.stringify({...client.application,publicKey:Buffer.from(desktop.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')})+');');
 const values={keyless_credential_id:'real-phone-local-id',keyless_public_key:options.wrongPhone?b64.fromByteArray(nacl.sign.keyPair().publicKey):publicKey,keyless_private_key:privateKey},exports={};
 vm.runInNewContext(ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,esModuleInterop:true}}).outputText,{exports,TextEncoder,Uint8Array,Date:class extends Date{static now(){return clock;}},require:name=>{
  if(name==='tweetnacl')return nacl;if(name==='base64-js')return{...b64,toByteArray:v=>{const bytes=b64.toByteArray(v);if(v===privateKey)secret=bytes;return bytes;}};
  if(name==='expo-secure-store')return{getItemAsync:async key=>{events.push(key);return values[key];}};
  if(name==='expo-local-authentication')return{hasHardwareAsync:async()=>true,isEnrolledAsync:async()=>true,authenticateAsync:async opts=>{events.push('biometric');assert(opts.disableDeviceFallback);if(options.cancel)review.cancel();if(options.expire)clock+=300001;if(options.identityChange)values.keyless_credential_id='changed';return{success:!options.deny};}};throw Error('Unexpected dependency');
 }});
 async function approve(request=plan.phoneRequest){review=await exports.reviewHostedRecoverySetup(JSON.stringify(request));return review.approve();}
 return{plan,code,events,secret:()=>secret,approve,service,desktop,client,config};
}
test('physical recovery uses real phone key without changing local credential ID; two proofs verify',async()=>{
 const x=fixture(),response=await x.approve(),complete=completePlan(x.plan,response);assert.equal(response.credentialId,'fixture-physical-phone');assert.equal(complete.bundle.phoneSignature,response.signature);assert.equal(p.hash(complete.nextDocument),complete.nextRevision);assert(x.events.indexOf('biometric')<x.events.indexOf('keyless_private_key'));assert(x.secret().every(v=>v===0));assert(!JSON.stringify(complete).includes(x.code));
});
for(const option of ['wrongPhone','cancel','deny','expire'])test('physical recovery '+option+' blocks private key access',async()=>{const x=fixture({[option]:true});await assert.rejects(x.approve());assert(!x.events.includes('keyless_private_key'));});
test('physical recovery identity change wipes secret and yields no proof',async()=>{const x=fixture({identityChange:true});await assert.rejects(x.approve());assert(x.secret().every(v=>v===0));});
test('physical recovery rejects substituted account, generation and recovery binding before biometrics',async()=>{
 for(const change of [{scope:'fixture:other'},{generation:1},{desktopBindingSignature:Buffer.alloc(64).toString('base64')}]){const x=fixture();await assert.rejects(x.approve({...x.plan.phoneRequest,...change}));assert(!x.events.includes('biometric'));}
});
test('physical recovery rejects another response and invalid phone signature',async()=>{const x=fixture(),proof=await x.approve();assert.throws(()=>completePlan(x.plan,{...proof,credentialId:'wrong'}));assert.throws(()=>completePlan(x.plan,{...proof,phoneBindingSignature:Buffer.alloc(64).toString('base64')}));});
test('approved setup commits through actual authority and resumes after lost prepare/finish replies',async()=>{
 for(const failure of ['prepare-setup','finish']){
  const x=fixture(),plan=completePlan(x.plan,await x.approve()),filename=path.join(fs.mkdtempSync(path.join(os.tmpdir(),'physical-setup-test-')),'authority.sqlite');
  initializeFixture(filename,{audience:x.config.audience,scope:x.config.scope,clientId:x.client.clientId,clientKey:x.desktop.publicKey.export({type:'spki',format:'pem'}),issuerKey:x.desktop.publicKey.export({type:'spki',format:'pem'}),revision:x.plan.state.revision,recoveryPolicy:x.plan.policy});
  let authority=openAuthority(filename,x.service.privateKey),lost=false;
  async function call(action,args){const req=p.request(x.desktop.privateKey,x.config.audience,x.client.clientId,action,args),result=p.response(authority.handle(req),x.service.publicKey,req);if(action===failure&&!lost){lost=true;throw Error('Lost reply');}return result;}
  try{await assert.rejects(applyPlan(plan,call),/Lost reply/);authority.close();authority=openAuthority(filename,x.service.privateKey);assert.equal((await applyPlan(plan,call)).generation,1);assert.equal((await applyPlan(plan,call)).generation,1);}finally{authority.close();}
 }
});
