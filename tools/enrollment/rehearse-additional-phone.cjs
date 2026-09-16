'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {generateKeyPairSync,createPrivateKey,createHash,sign}=require('node:crypto');
const {exportComputer}=require('./export-computer.cjs');
const {createAdditionalPhoneStore}=require('./shared/additional-phone-store.cjs');
const {startAdditionalPhoneSession}=require('./shared/additional-phone-session.cjs');
const {createAdditionalPhoneServer}=require('./shared/additional-phone-server.cjs');
const {createLocalEnrollmentPrompt}=require('./shared/local-enrollment-prompt.cjs');
const {listenLoopback}=require('./shared/loopback-listener.cjs');
const {signedBytes}=require('./shared/additional-phone-proof.cjs');
async function main(){
 if(process.argv.length!==4||!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Run in a dedicated terminal: node rehearse-additional-phone.cjs PATH_TO_KEYLESS EXISTING_PHONE_CREDENTIAL_ID');
 const root=path.resolve(process.argv[2]),authorizingCredentialId=process.argv[3];exportComputer(root);
 // Copy public trust only. The live trust store is never supplied to the writer.
 const liveSnapshot=createAdditionalPhoneStore(path.join(root,'web-demo/.keyless')).snapshot();
 if(!liveSnapshot.credentials.some(entry=>entry.credentialId===authorizingCredentialId))throw Error('Selected phone is not locally trusted');
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-add-phone-rehearsal-'));
 fs.writeFileSync(path.join(directory,'trusted-phone-keys.json'),JSON.stringify({version:1,credentials:liveSnapshot.credentials}));
 const store=createAdditionalPhoneStore(directory);
 const pin=JSON.parse(fs.readFileSync(path.join(root,'web-demo/.keyless/trusted-enrollment-desktop.json'),'utf8'));
 // Explicit simulation scope in memory only; no live authority migration.
 const authority={...pin,purpose:'keyless-local-add-phone-enrollment-v1'};
 const stored=JSON.parse(fs.readFileSync(path.join(root,'desktop/.keyless/web-browser-client.json'),'utf8'));
 const records=Array.isArray(stored)?stored:[stored];if(records.length!==1||records[0].version!==1)throw Error('Exactly one browser registration required');
 const simulated=generateKeyPairSync('ed25519');
 const candidate={credentialId:'SIMULATED-PHONE-'+require('node:crypto').randomUUID(),publicKey:Buffer.from(simulated.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
 const privateKey=createPrivateKey(fs.readFileSync(path.join(root,'desktop/.keyless/desktop-private.pem')));
 const session=startAdditionalPhoneSession({authority,privateKey,registeredBrowser:records[0],store,authorizingCredentialId,candidate,
  confirmCandidate:createLocalEnrollmentPrompt({operation:'add-phone'})});
 const context=session.publicContext.context;
 const fixturePhoneResponse={type:'keyless-add-phone-response-v1',role:'phone',transactionId:context.transactionId,candidate,authorizingCredentialId,
  signature:sign(null,signedBytes('phone',context,candidate),simulated.privateKey).toString('base64')};
 const presentation={...session,publicContext:{...session.publicContext,fixturePhoneResponse}};
 const qr=require(require.resolve('qrcode',{paths:[path.join(root,'desktop')]}));
 const svgs={phone:'<svg xmlns="http://www.w3.org/2000/svg"/>',existingPhone:await qr.toString(JSON.stringify(session.requests.existingPhone),{type:'svg',errorCorrectionLevel:'M',margin:4,width:760})};
 let listeners;
 try{listeners=await listenLoopback(()=>createAdditionalPhoneServer(presentation,svgs,{rehearsal:true,fixturePhone:true}));}
 catch(error){session.cancel();if(error.code==='EADDRINUSE')throw Error('Stop the Windows launcher or other setup terminal first; port 4000 is occupied. No process was stopped.');throw error;}
 console.log('REHEARSAL ONLY: your real trusted phone authorizes a simulated new phone. Live trust is unchanged.');
 console.log('Open http://localhost:4000/keyless-add-phone in your registered Chrome profile.');
 console.log('On your iPhone: M → Review phone setup → Add another phone. Scan the trusted-phone QR.');
 console.log('Simulated new phone fingerprint (compare on the iPhone review and terminal prompt):');
 console.log(createHash('sha256').update(Buffer.from(candidate.publicKey,'base64')).digest('hex').match(/.{8}/g).join(' '));
 console.log('Local setup code: '+session.setup.code+'\nDisposable directory: '+directory+'\nExpires in five minutes.');
 const stop=()=>{session.cancel();void listeners.close();};
 const timer=setTimeout(()=>{console.log('Rehearsal expired. Restart the normal Windows launcher when finished.');stop();},Math.max(1,context.expiresAt-Date.now()));
 process.once('SIGINT',()=>{clearTimeout(timer);stop();});
}
if(require.main===module)main().catch(error=>{console.error(error.message);process.exitCode=1;});
