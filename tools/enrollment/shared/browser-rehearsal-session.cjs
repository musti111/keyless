'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {createPublicKey,createHash,sign}=require('node:crypto');
const {EnrollmentVerifier}=require('./enrollment-proof.cjs');
const {DesktopEnrollmentGate}=require('./desktop-enrollment-gate.cjs');
const {createFirstPhoneStore}=require('./first-phone-store.cjs');

function startBrowserSession({authority,privateKey,registeredBrowser,confirmCandidate,now=Date.now,trustDirectory}) {
 if(authority.origin!=='http://localhost:4000'||registeredBrowser.origin!==authority.origin||
   typeof registeredBrowser.clientId!=='string'||!registeredBrowser.clientId)throw Error('Registered browser configuration required');
 const fingerprint=createHash('sha256').update(createPublicKey(privateKey).export({type:'spki',format:'der'})).digest('hex');
 if(fingerprint!==authority.publicKeyFingerprintSha256Spki)throw Error('Desktop signer does not match the trusted authority');
 const directory=trustDirectory===undefined?fs.mkdtempSync(path.join(os.tmpdir(),'keyless-real-browser-test-')):trustDirectory;
 const store=createFirstPhoneStore(directory);
 const verifier=new EnrollmentVerifier({authority,...store,now});
 const session=verifier.open(registeredBrowser.publicKeyJwk);
 const gate=new DesktopEnrollmentGate({...authority,registeredBrowserPublicKey:registeredBrowser.publicKeyJwk,confirmCandidate,now,
   signDesktop:bytes=>sign(null,bytes,privateKey).toString('base64')});
 const setup=gate.startLocally(session.context);
 const request=gate.requestForPhone();
 let used=false;
 return {
   directory,setup,request,cookie:session.cookie,
   publicContext:{request,clientId:registeredBrowser.clientId},
   cancel(){gate.cancelLocally();verifier.cancel(session.context.transactionId);},
   async submit({clientId,response,browserSignature,code},cookie,origin){
     if(used||cookie!==session.cookie||origin!==authority.origin||clientId!==registeredBrowser.clientId)throw Error('Original registered browser required');
     if(!response||response.type!=='keyless-enrollment-phone-response-v1'||response.transactionId!==session.context.transactionId)throw Error('Invalid phone response');
     const candidate={credentialId:response.candidate?.credentialId,publicKey:response.candidate?.publicKey};
     const desktopProof=await gate.submit({code,candidate,phoneSignature:response.phoneSignature,browserSignature,origin});
     const result=await verifier.redeem({transactionId:session.context.transactionId,cookie,origin,candidate,
       phoneSignature:response.phoneSignature,browserSignature,...desktopProof});
     used=true;return result;
   },
 };
}
module.exports={startBrowserSession};
