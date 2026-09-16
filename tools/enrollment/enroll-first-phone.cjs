'use strict';
const fs=require('node:fs'),path=require('node:path'),{createPrivateKey}=require('node:crypto');
const {check}=require('./check-live-setup.cjs');
const {startBrowserSession}=require('./shared/browser-rehearsal-session.cjs');
const {createBrowserTestServer}=require('./shared/browser-test-server.cjs');
const {createLocalEnrollmentPrompt}=require('./shared/local-enrollment-prompt.cjs');
const {listenLoopback}=require('./shared/loopback-listener.cjs');
async function main(){
 if(process.argv.length!==4||process.argv[3]!=='--live'||!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Run in a dedicated local terminal: node enroll-first-phone.cjs PATH_TO_KEYLESS --live');
 const root=path.resolve(process.argv[2]);
 if(check(root).firstPhoneSetup!=='eligible')throw Error('Trusted phones already exist. First-phone setup cannot replace or add to them. Nothing changed.');
 const trustDirectory=path.join(root,'web-demo/.keyless');
 const authority=JSON.parse(fs.readFileSync(path.join(root,'web-demo/.keyless/trusted-enrollment-desktop.json'),'utf8'));
 const stored=JSON.parse(fs.readFileSync(path.join(root,'desktop/.keyless/web-browser-client.json'),'utf8'));
 const records=Array.isArray(stored)?stored:[stored];if(records.length!==1||records[0].version!==1)throw Error('This setup requires exactly one existing browser registration. Nothing replaced.');
 const privateKey=createPrivateKey(fs.readFileSync(path.join(root,'desktop/.keyless/desktop-private.pem')));
 const session=startBrowserSession({authority,privateKey,registeredBrowser:records[0],confirmCandidate:createLocalEnrollmentPrompt(),trustDirectory});
 const qr=require(require.resolve('qrcode',{paths:[path.join(root,'desktop')]}));
 const svg=await qr.toString(JSON.stringify(session.request),{type:'svg',errorCorrectionLevel:'M',margin:4,width:760});
 let listener;
 try{listener=await listenLoopback(()=>createBrowserTestServer(session,svg,{live:true}));}
 catch(error){session.cancel();if(error.code==='EADDRINUSE')throw Error('Port 4000 is busy. Stop Web Demo or the Windows launcher first. No process was stopped.');throw error;}
 console.log('LIVE first-phone enrollment. A successful approval writes the Web Demo phone trust file.');
 console.log('Open http://localhost:4000/keyless-enrollment in the registered Chrome profile.');
 console.log('Local setup code: '+session.setup.code);
 console.log('The page uses the existing non-exportable browser key. No registration or private key is exported.');
 console.log('Local trust directory: '+session.directory+'\nExpires in five minutes. Keep this terminal open for local approval.');
 const shutdown=()=>{session.cancel();void listener.close();};
 const timer=setTimeout(()=>{console.log('Setup window ended. Restart your normal Windows launcher when finished.');shutdown();},Math.max(1,session.setup.expiresAt-Date.now()));
 process.once('SIGINT',()=>{clearTimeout(timer);shutdown();});
}
if(require.main===module)main().catch(error=>{console.error(error.message);process.exitCode=1;});
