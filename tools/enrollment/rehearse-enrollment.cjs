'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {generateKeyPairSync,createPrivateKey,createPublicKey,createHash,sign}=require('node:crypto');
const {EnrollmentVerifier,signedBytes}=require('./shared/enrollment-proof.cjs');
const {DesktopEnrollmentGate}=require('./shared/desktop-enrollment-gate.cjs');
const {createFirstPhoneStore}=require('./shared/first-phone-store.cjs');
const {createLocalEnrollmentPrompt}=require('./shared/local-enrollment-prompt.cjs');
const {exportComputer}=require('./export-computer.cjs');
const {writeRequestQr}=require('./shared/request-qr.cjs');

// Explicit offline rehearsal. No HTTP, database, live browser registration or
// live pin writes. Browser proof is a fixture, not proof from the saved browser.
function startRehearsal({authority,privateKey,confirmCandidate,now=Date.now}){
 const actual=createHash('sha256').update(createPublicKey(privateKey).export({type:'spki',format:'der'})).digest('hex');
 if(actual!==authority.publicKeyFingerprintSha256Spki)throw Error('Local signing key differs from the trusted enrollment authority');
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-enrollment-rehearsal-'));
 const store=createFirstPhoneStore(directory);
 const verifier=new EnrollmentVerifier({authority,...store,now});
 const browser=generateKeyPairSync('ec',{namedCurve:'P-256'});
 const publicBrowser=browser.publicKey.export({format:'jwk'});
 const session=verifier.open(publicBrowser);
 const gate=new DesktopEnrollmentGate({...authority,registeredBrowserPublicKey:publicBrowser,now,confirmCandidate,
   signDesktop:bytes=>sign(null,bytes,privateKey).toString('base64')});
 const setup=gate.startLocally(session.context);
 const request=gate.requestForPhone();
 return {
   request,setup,directory,
   cancel(){gate.cancelLocally();verifier.cancel(session.context.transactionId);},
   async accept(encoded,code){
     if(typeof encoded!=='string'||encoded.length>4096)throw Error('Invalid phone response');
     const response=JSON.parse(encoded);
     if(response.type!=='keyless-enrollment-phone-response-v1'||response.transactionId!==session.context.transactionId ||
       Object.keys(response).sort().join(',')!=='candidate,phoneSignature,transactionId,type')throw Error('Wrong phone response');
     const candidate=response.candidate;
     const browserSignature=sign('sha256',signedBytes('browser',session.context,candidate),
       {key:browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
     const desktopProof=await gate.submit({code,candidate,phoneSignature:response.phoneSignature,browserSignature,origin:authority.origin});
     return verifier.redeem({transactionId:session.context.transactionId,cookie:session.cookie,origin:authority.origin,
       candidate,phoneSignature:response.phoneSignature,browserSignature,...desktopProof});
   },
 };
}

async function main(){
 const root=process.argv[2];if(!root||process.argv.length!==3)throw Error('Usage: node rehearse-enrollment.cjs PATH_TO_KEYLESS');
 if(!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Run in a dedicated interactive local terminal');
 const qrcode=require(require.resolve('qrcode',{paths:[path.resolve(root,'desktop')]}));
 exportComputer(root); // Validate existing public pin before accessing the local signer.
 const authority=JSON.parse(fs.readFileSync(path.join(root,'web-demo','.keyless','trusted-enrollment-desktop.json'),'utf8'));
 const privateKey=createPrivateKey(fs.readFileSync(path.join(root,'desktop','.keyless','desktop-private.pem')));
 const rehearsal=startRehearsal({authority,privateKey,confirmCandidate:createLocalEnrollmentPrompt()});
 const readline=require('node:readline/promises');
 const input=readline.createInterface({input:process.stdin,output:process.stdout,terminal:true});
 const deadline=new AbortController();
 const timeout=setTimeout(()=>{rehearsal.cancel();deadline.abort();input.close();},Math.max(1,rehearsal.setup.expiresAt-Date.now()));
 try {
   const qrFile=await writeRequestQr(rehearsal.request,rehearsal.directory,qrcode);
   console.log('LOCAL ENROLLMENT REHEARSAL — uses a temporary browser fixture and a disposable trust file.');
   console.log('Live browser registration, phone identity, database and website pins remain unchanged.');
   console.log('Open this local file in your browser, then scan it using M → Review phone setup → Scan setup QR:\n'+qrFile);
   console.log('Copy this signed request into M → Review phone setup on the iPhone (expires in five minutes):\n'+JSON.stringify(rehearsal.request));
   console.log('\nLocal one-time setup code: '+rehearsal.setup.code);
   const response=await input.question('\nAfter approving on the phone, paste its complete response JSON here:\n',{signal:deadline.signal});
   const code=await input.question('Enter the local setup code: ',{signal:deadline.signal});
   input.close();
   const result=await rehearsal.accept(response,code);
   console.log('PASS: phone, fixture browser and desktop proofs verified; disposable enrollment saved.');
   console.log('Credential: '+result.credentialId+'\nDisposable directory: '+rehearsal.directory);
   console.log('This does not establish a live web session or complete guided-enrollment deployment.');
 } finally {clearTimeout(timeout);input.close();rehearsal.cancel();}
}
if(require.main===module)main().catch(()=>{console.error('Enrollment rehearsal failed or was cancelled. No live trust was changed.');process.exitCode=1;});
module.exports={startRehearsal};
