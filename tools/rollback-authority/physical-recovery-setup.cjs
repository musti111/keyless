'use strict';
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto'),p=require('./protocol.cjs'),life=require('./lifecycle-verifier.cjs'),pos=require('./recovery-possession.cjs');
const repo=process.env.KEYLESS_TEST_REPO||require('./repo-path.cjs');
const codes=require(path.join(repo,'tools/enrollment/shared/recovery-code.cjs'));
const FINGERPRINT='f3def6cd015e4aa3c00d189d3451f01831765301d35fa43b4cf8efede3165bc6';
function createPlan(config,client,publicKey,state){
 const desktop=c.createPrivateKey(client.desktopPrivateKey),browser=c.createPrivateKey(client.browserPrivateKey),pem=k=>c.createPublicKey(k).export({type:'spki',format:'pem'});
 const document=JSON.stringify({version:1,credentials:[{credentialId:client.credentialId,publicKey}]});
 if(state.scope!==config.scope||state.phase!=='active'||state.generation!==0||state.revision!==p.hash(document))throw Error('Fresh disposable account required');
 const policy={document,application:client.application,setupCredentialId:client.credentialId,recoveryId:null,desktopPublicKey:pem(desktop),browserPublicKeyJwk:c.createPublicKey(browser).export({format:'jwk'})};
 const generated=codes.generateRecoveryCode({...client.application,credentialId:client.credentialId,publicKey});
 const context={transactionId:c.randomUUID(),nonce:c.randomBytes(32).toString('base64url'),expiresAt:Date.now()+300000,...client.application,browserKeyFingerprint:p.hash(c.createPublicKey(browser).export({type:'spki',format:'der'})),trustRevision:state.revision,recoveryRecord:generated.record};
 const sign=(key,bytes)=>c.sign(key===browser?'sha256':null,bytes,key===browser?{key,dsaEncoding:'ieee-p1363'}:key).toString('base64');
 const request={type:'keyless-recovery-setup-request-v1',context};request.signature=sign(desktop,Buffer.from(JSON.stringify(request)));
 const setup=require(path.join(repo,'tools/enrollment/shared/recovery-setup-session.cjs'));
 const bundle={audience:config.audience,scope:config.scope,generation:0,context,recoveryPublicKey:pos.publicKey(generated.code,config.scope),desktopSignature:request.signature,browserSignature:sign(browser,setup.signedBytes('browser',context))};
 const binding=life.binding('setup',bundle);Object.assign(bundle,{desktopBindingSignature:sign(desktop,binding),browserBindingSignature:sign(browser,binding),recoverySignature:pos.sign(generated.code,config.scope,binding)});
 const phoneRequest={type:'keyless-anchor-mobile-setup-test-v1',audience:config.audience,scope:config.scope,generation:0,request,recoveryPublicKey:bundle.recoveryPublicKey,desktopBindingSignature:bundle.desktopBindingSignature};
 return{code:generated.code,plan:{type:'keyless-disposable-physical-recovery-plan-v1',config,policy,state,bundle,phoneRequest}};
}
function completePlan(plan,response){
 p.exact(response,'type,transactionId,credentialId,signature,phoneBindingSignature');
 if(response.type!=='keyless-anchor-mobile-setup-response-test-v1'||response.transactionId!==plan.bundle.context.transactionId||response.credentialId!==plan.policy.setupCredentialId)throw Error('Wrong phone response');
 const bundle={...plan.bundle,phoneSignature:response.signature,phoneBindingSignature:response.phoneBindingSignature};
 const next=life.verifySetup(plan.policy,plan.state,plan.config.audience,bundle);
 return{...plan,bundle,nextDocument:next.nextDocument,nextRevision:p.hash(next.nextDocument)};
}
async function applyPlan(plan,call){
 let state=await call('read',{scope:plan.config.scope});const tx=plan.bundle.context.transactionId;if(state.scope!==plan.config.scope)throw Error('Wrong account reply');
 if(state.phase==='active'&&state.generation===1&&state.revision===plan.nextRevision&&state.transactionId===tx)return state;
 if(state.phase==='active'&&state.generation===0&&state.revision===plan.state.revision)state=await call('prepare-setup',{scope:plan.config.scope,bundle:plan.bundle});
 if(state.phase!=='pending'||state.generation!==0||state.revision!==plan.state.revision||state.transactionId!==tx||state.nextRevision!==plan.nextRevision)throw Error('Unexpected account state; saved plan retained');
 state=await call('finish',{scope:plan.config.scope,transactionId:tx,installedRevision:plan.nextRevision});
 if(state.scope!==plan.config.scope||state.phase!=='active'||state.generation!==1||state.revision!==plan.nextRevision||state.transactionId!==tx)throw Error('Setup completion not verified');return state;
}
function save(file,value){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,JSON.stringify(value,null,2)+'\n');fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
async function main(){
 const[directory,mode,responseFile]=process.argv.slice(2);if(!directory||!['prepare','restart','apply','resume','verify'].includes(mode))throw Error('Usage: node physical-recovery-setup.cjs <prepared account directory> prepare|restart|apply|resume|verify [phone-response-file]');
 const dir=path.join(directory,'client-private'),config=JSON.parse(fs.readFileSync(path.join(dir,'public-config.json')));
 if(require('./service-config.cjs').reviewServiceConfig(config).configurationFingerprint!==FINGERPRINT)throw Error('Wrong disposable account');
 const client=JSON.parse(fs.readFileSync(path.join(dir,'physical-phone-client.json'))),pins=JSON.parse(fs.readFileSync(path.join(directory,'PUBLIC-PINS.json')));
 if(client.type!=='keyless-disposable-physical-phone-client-v1'||pins.scope!==config.scope||pins.audience!==config.audience||pins.configurationFingerprint!==FINGERPRINT)throw Error('Wrong test identities');
 const token=fs.readFileSync(path.join(dir,'access-token.txt'),'utf8').trim();if(!/^[a-f0-9]{64}$/.test(token))throw Error('Invalid token');
 async function call(action,args){const request=p.request(c.createPrivateKey(client.desktopPrivateKey),config.audience,client.clientId,action,args),reply=await fetch(config.endpoint,{method:'POST',redirect:'error',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify(request),signal:AbortSignal.timeout(15000)});if(reply.status!==200)throw Error('Authority refused '+action+'; HTTP '+reply.status);let size=0;const chunks=[];for await(const chunk of reply.body){size+=chunk.length;if(size>16384)throw Error('Oversized response');chunks.push(chunk);}return p.response(JSON.parse(Buffer.concat(chunks).toString('utf8')),c.createPublicKey(config.publicKey),request);}
 const draft=path.join(dir,'recovery-draft.json'),complete=path.join(dir,'recovery-approved-plan.json');
 if(mode==='prepare'||mode==='restart'){
  if(fs.existsSync(complete)||(mode==='prepare'&&fs.existsSync(draft)))throw Error('Saved recovery plan exists; use restart for an expired draft, resume for an approved plan');
  const {readTerminalLine}=require(path.join(repo,'tools/enrollment/shared/private-terminal-input.cjs'));
  if(!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Interactive terminal required');
  const result=createPlan(config,client,pins.phonePublicKey,await call('read',{scope:config.scope})),confirmation=c.randomBytes(4).toString('hex');
  console.log('DISPOSABLE TEST RECOVERY ONLY. Save privately, separate from the phone:\n'+result.code);
  if(await readTerminalLine('After saving, type "saved '+confirmation+'": ')!=='saved '+confirmation)throw Error('Cancelled; no setup submitted');
  if(Date.now()>=result.plan.bundle.context.expiresAt)throw Error('Request expired while saving; no setup submitted');
  if(mode==='restart'){const suffix='.expired-'+c.randomUUID();for(const file of [draft,path.join(directory,'RECOVERY-REQUEST.json')])if(fs.existsSync(file))fs.renameSync(file,file+suffix);}
  save(draft,result.plan);save(path.join(directory,'RECOVERY-REQUEST.json'),result.plan.phoneRequest);
  console.log('Prepared only. Open RECOVERY-REQUEST.json and paste it into Disposable recovery setup on your iPhone. Expires in five minutes from creation.');return;
 }
 let plan;
 if(mode==='apply'){
  if(!responseFile||fs.existsSync(complete))throw Error('Response file required; use resume for an existing approved plan');
  if(fs.statSync(responseFile).size>2048)throw Error('Oversized phone response');
  plan=completePlan(JSON.parse(fs.readFileSync(draft)),JSON.parse(fs.readFileSync(responseFile)));save(complete,plan);
 }else plan=JSON.parse(fs.readFileSync(complete));
 if(plan.config.scope!==config.scope||plan.config.audience!==config.audience||plan.config.publicKey!==config.publicKey||p.hash(plan.nextDocument)!==plan.nextRevision)throw Error('Wrong saved plan');
 const state=mode==='verify'?await call('read',{scope:config.scope}):await applyPlan(plan,call);
 if(state.scope!==config.scope||state.phase!=='active'||state.generation!==1||state.revision!==plan.nextRevision||state.transactionId!==plan.bundle.context.transactionId)throw Error('Recovery setup not confirmed');
 console.log(JSON.stringify({status:'PASS',scope:state.scope,generation:state.generation,phase:state.phase,recoveryEnabled:true,liveAccountChanged:false},null,2));
}
module.exports={createPlan,completePlan,applyPlan};
if(require.main===module)main().catch(error=>{console.error(error.message);process.exitCode=1;});
