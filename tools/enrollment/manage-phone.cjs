'use strict';
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto');
const {createRecoveryStore}=require('./shared/recovery-store.cjs');
const {createRecoverySetupSession}=require('./shared/recovery-setup-session.cjs');
const {createRecoveryReplacementSession,signedBytes}=require('./shared/recovery-replacement-session.cjs');
const {createRevocationSession}=require('./shared/revocation-session.cjs');
const {createRecoverySetupServer}=require('./shared/recovery-setup-server.cjs');
const {createRecoveryReplacementServer}=require('./shared/recovery-replacement-server.cjs');
const {readTerminalLine}=require('./shared/private-terminal-input.cjs');
const {verifyRecoveryCode}=require('./shared/recovery-code.cjs');
const {listenLoopback}=require('./shared/loopback-listener.cjs');
function readJson(file){const stat=fs.lstatSync(file);if(!stat.isFile()||stat.isSymbolicLink()||stat.size>1048576)throw Error('Regular protected configuration required');return JSON.parse(fs.readFileSync(file,'utf8'));}
function singleBrowser(value){
  const records=Array.isArray(value)?value:[value];
  if(records.length!==1||!records[0]||typeof records[0]!=='object'||Array.isArray(records[0])||records[0].version!==1)throw Error('Exactly one browser registration is required.');
  return records[0];
}
async function main(){
  const [rootArg,operation,credentialId,flag]=process.argv.slice(2);
  if(process.argv.length!==6||flag!=='--live'||!['setup','recover','revoke'].includes(operation)||!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Usage: node tools/enrollment/manage-phone.cjs PATH setup|recover|revoke CREDENTIAL_ID --live');
  const root=path.resolve(rootArg),directory=path.join(root,'web-demo/.keyless'),store=createRecoveryStore(directory),state=store.snapshot();
  if(!state.credentials.some(p=>p.credentialId===credentialId))throw Error('Unknown selected phone');
  const authorityFile=path.join(directory,'trusted-recovery-desktop.json');
  let authority;
  if(fs.existsSync(authorityFile))authority=readJson(authorityFile);
  else {
    if(operation!=='setup')throw Error('Enable live recovery with your trusted phone first.');
    const original=readJson(path.join(directory,'trusted-enrollment-desktop.json'));
    console.log('LIVE recovery authority will use your verified desktop key for this website. Existing phone pins are preserved.');
    if(await readTerminalLine('Type "enable live recovery" to provision this purpose: ')!=='enable live recovery')throw Error('Cancelled');
    authority={...original,purpose:'keyless-local-recovery-v1'};
    // Written after session construction validates the key and browser below.
  }
  const record=state.recovery.find(r=>r.credentialId===credentialId);
  if(operation!=='setup'&&!record)throw Error('This phone has no saved recovery code.');
  const registeredBrowser=singleBrowser(readJson(path.join(root,'desktop/.keyless/web-browser-client.json')));
  const privateKey=c.createPrivateKey(fs.readFileSync(path.join(root,'desktop/.keyless/desktop-private.pem')));
  const options={authority,privateKey,registeredBrowser,store,credentialId,recoveryId:record?.id};
  const confirmSave=async(code,expected,signal)=>{
    console.log('\nLIVE recovery code — save privately, separate from this phone:\n'+code);
    return await readTerminalLine('After saving, type "'+expected+'": ',{signal})===expected;
  };
  let session,svg='';
  if(operation==='setup')session=createRecoverySetupSession({...options,confirmEnable:({context,code},signal)=>confirmSave(code,'saved '+context.recoveryRecord.id.slice(-8),signal)});
  else {
    let candidate;
    if(operation==='recover'){
      console.log('On the NEW phone: Review phone setup → Recover onto this phone. Copy its public candidate JSON here. Never reset your current phone to simulate replacement.');
      candidate=JSON.parse(await readTerminalLine('New phone public JSON: ',{maxLength:4096}));
      if(Object.keys(candidate).sort().join(',')!=='credentialId,publicKey')throw Error('Public candidate JSON required');
    }
    const approveLocally=async({context,replacementCode},signal)=>{
      let code=await readTerminalLine('Recovery code (input hidden): ',{hidden:true,signal});
      if(!verifyRecoveryCode(record,code)){code='';throw Error('Recovery refused');}
      console.log('LIVE '+operation.toUpperCase()+' for phone '+JSON.stringify(credentialId));
      if(operation==='revoke')console.log('This blocks this phone even if it is your last phone. Keep the recovery code to enroll a replacement.');
      const expected=operation+' '+context.transactionId.slice(-8);
      const confirmed=operation==='recover'?await confirmSave(replacementCode,expected,signal):await readTerminalLine('Type "'+expected+'" to block this phone: ',{signal})===expected;
      return {code,confirmed};
    };
    session=operation==='recover'?createRecoveryReplacementSession({...options,candidate,approveLocally}):createRevocationSession({...options,approveLocally});
  }
  if(!fs.existsSync(authorityFile))fs.writeFileSync(authorityFile,JSON.stringify(authority,null,2)+'\n',{flag:'wx',mode:0o600});
  if(operation!=='revoke'){
    const request=operation==='setup'?session.request:{type:'keyless-recovery-replacement-request-v1',context:session.publicContext.context,signature:c.sign(null,signedBytes('desktop',session.publicContext.context),privateKey).toString('base64')};
    const qr=require(require.resolve('qrcode',{paths:[path.join(root,'desktop')]}));svg=await qr.toString(JSON.stringify(request),{type:'svg',errorCorrectionLevel:'M',margin:4,width:760});
  }
  const adapter={...session,submit:async(...args)=>{const result=await session.submit(...args);console.log('SUCCESS: '+result.status+'. Restart the normal Windows launcher when finished.');return result;}};
  let listener;try{listener=await listenLoopback(()=>operation==='setup'?createRecoverySetupServer(adapter,svg,{live:true}):createRecoveryReplacementServer(adapter,svg,{live:true,operation}));}catch(error){session.cancel();throw error;}
  const stop=()=>{session.cancel();void listener.close();};
  const timer=setTimeout(stop,Math.max(1,session.publicContext.context.expiresAt-Date.now()));
  process.once('SIGINT',()=>{clearTimeout(timer);stop();});process.once('SIGTERM',()=>{clearTimeout(timer);stop();});
  console.log('LIVE '+operation+' — only approve the selected operation. Expires in five minutes.');
  console.log('Open http://localhost:4000/'+(operation==='setup'?'keyless-recovery-setup':'keyless-recovery-replacement')+' in your registered Chrome profile.');
  if(operation==='setup')console.log('Local setup code: '+session.setupCode);
}
module.exports={readJson,singleBrowser};
if(require.main===module)main().catch(error=>{console.error(error.code==='EADDRINUSE'?'Port 4000 is busy. Stop the Windows launcher, then retry.':error.message);process.exitCode=1;});
