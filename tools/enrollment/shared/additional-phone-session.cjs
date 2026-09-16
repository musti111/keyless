'use strict';
const {createPublicKey,createHash,sign}=require('node:crypto');
const {AdditionalPhoneVerifier}=require('./additional-phone-proof.cjs');
const {AdditionalPhoneGate}=require('./additional-phone-gate.cjs');
// Caller selects candidate, authorizing phone, authority and store locally.
// HTTP can only submit proofs for this already-opened, immutable ceremony.
function startAdditionalPhoneSession({authority,privateKey,registeredBrowser,store,authorizingCredentialId,candidate,confirmCandidate,now=Date.now}){
 if(authority.origin!=='http://localhost:4000'||registeredBrowser.origin!==authority.origin||typeof registeredBrowser.clientId!=='string'||!registeredBrowser.clientId)throw Error('Registered local browser required');
 const signer=createPublicKey(privateKey);
 if(createHash('sha256').update(signer.export({type:'spki',format:'der'})).digest('hex')!==authority.publicKeyFingerprintSha256Spki)throw Error('Wrong local signer');
 const verifier=new AdditionalPhoneVerifier({authority,registeredBrowserPublicKey:registeredBrowser.publicKeyJwk,...store,now});
 const ceremony=verifier.openLocally(authorizingCredentialId);
 const selected=Object.freeze({credentialId:candidate?.credentialId,publicKey:candidate?.publicKey});
 const gate=new AdditionalPhoneGate({...authority,registeredBrowserPublicKey:registeredBrowser.publicKeyJwk,snapshot:store.snapshot,confirmCandidate,now,
  signDesktop:bytes=>sign(null,bytes,privateKey).toString('base64')});
 const setup=gate.startLocally(ceremony.context,selected);
 const requests=Object.freeze({phone:gate.requestForPhone('phone'),existingPhone:gate.requestForPhone('existing-phone')});
 let used=false;
 return {setup,cookie:ceremony.cookie,publicContext:Object.freeze({context:ceremony.context,candidate:selected,clientId:registeredBrowser.clientId}),requests,
  cancel(){gate.cancelLocally();verifier.cancel();},
  async submit({clientId,phoneResponse,existingPhoneResponse,browserSignature,code},cookie,origin){
   if(used||clientId!==registeredBrowser.clientId||cookie!==ceremony.cookie||origin!==authority.origin)throw Error('Original browser required');
   function response(value,role){
    if(!value||value.type!=='keyless-add-phone-response-v1'||value.role!==role||value.transactionId!==ceremony.context.transactionId||value.authorizingCredentialId!==ceremony.context.authorizingCredentialId||value.candidate?.credentialId!==selected.credentialId||value.candidate?.publicKey!==selected.publicKey)throw Error('Wrong phone response');
    return value.signature;
   }
   const phoneSignature=response(phoneResponse,'phone'),existingPhoneSignature=response(existingPhoneResponse,'existing-phone');
   const desktop=await gate.submit({candidate:selected,phoneSignature,existingPhoneSignature,browserSignature,code,origin});
   const result=verifier.redeem({transactionId:ceremony.context.transactionId,cookie,origin,candidate:selected,phoneSignature,existingPhoneSignature,browserSignature,...desktop});
   used=true;return result;
  }
 };
}
module.exports={startAdditionalPhoneSession};
