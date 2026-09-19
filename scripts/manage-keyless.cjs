'use strict';
const path=require('node:path'),{spawn}=require('node:child_process');
const {createRecoveryStore}=require('../tools/enrollment/shared/recovery-store.cjs');
const {readTerminalLine}=require('../tools/enrollment/shared/private-terminal-input.cjs');
const {listening}=require('./start-keyless.cjs');
function choices(state){return state.credentials.map(p=>({...p,blocked:state.revoked.some(r=>r.credentialId===p.credentialId||r.publicKey===p.publicKey),recovery:state.recovery.some(r=>r.credentialId===p.credentialId&&r.publicKey===p.publicKey)}));}
function selection(value,length){if(!/^[1-9][0-9]*$/.test(value))throw Error('Choose one of the displayed numbers.');const n=Number(value)-1;if(n>=length)throw Error('Choose one of the displayed numbers.');return n;}
async function main(){
  if(process.platform!=='win32'||!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Open Manage-Keyless.cmd on your Windows PC.');
  const root=path.resolve(__dirname,'..'),phones=choices(createRecoveryStore(path.join(root,'web-demo/.keyless')).snapshot());
  console.log('\nKEYLESS · MANAGE YOUR PHONES\n');
  phones.forEach((p,i)=>console.log((i+1)+'. '+JSON.stringify(p.credentialId)+'\n   '+(p.blocked?'Blocked':'Trusted')+' · '+(p.recovery?'Recovery code ready':'Recovery not set up')));
  const phone=phones[selection(await readTerminalLine('\nChoose a phone number (Ctrl+C cancels): '),phones.length)];
  const actions=[{label:'Set up or replace a recovery code',operation:'setup'},{label:'Block a lost phone',operation:'revoke'},{label:'Recover onto a new phone',operation:'recover'}];
  actions.forEach((a,i)=>console.log((i+1)+'. '+a.label));
  const action=actions[selection(await readTerminalLine('Choose an action: '),actions.length)];
  if(phone.blocked&&action.operation!=='recover')throw Error('This phone is already blocked. Use recovery with a different phone identity.');
  if(!phone.recovery&&action.operation!=='setup')throw Error('This phone has no recovery code. Set one up while you still have the phone.');
  if(await listening(4000))throw Error('The Web Demo is running. Press Ctrl+C in its Windows launcher window, then reopen Manage-Keyless.cmd. Keep the Mac launcher running for iPhone approval.');
  console.log('\n'+action.label+' for '+JSON.stringify(phone.credentialId)+'. Follow the browser and local prompts.');
  const child=spawn(process.execPath,[path.join(root,'tools/enrollment/manage-phone.cjs'),root,action.operation,phone.credentialId,'--live'],{cwd:root,stdio:'inherit',windowsHide:true});
  child.once('error',()=>{console.error('Could not start phone management.');process.exitCode=1;});
  child.once('exit',code=>{process.exitCode=code||0;console.log('\nWhen finished, open Start-Keyless.cmd to resume normal sign-in.');});
}
module.exports={choices,selection};
if(require.main===module)main().catch(error=>{console.error(error.message);process.exitCode=1;});
