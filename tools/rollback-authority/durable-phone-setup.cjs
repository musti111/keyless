'use strict';
// Isolated recovery-setup bridge. Browser/desktop approvals are supplied by
// the caller; this module cannot manufacture them or enroll a live identity.
const {durableInstall}=require('./durable-install.cjs');
const {servePhoneRelay}=require('./phone-relay.cjs');
const {verifySetup}=require('./lifecycle-verifier.cjs');
const p=require('./protocol.cjs');
async function serveDurablePhoneSetup({directory,policy,bundle,client,receipt,checkpoint}){
  // Snapshot the reviewed inputs; caller mutation cannot alter an in-flight plan.
  const base=JSON.parse(JSON.stringify(bundle)),originalPolicy=JSON.parse(JSON.stringify(policy));
  delete base.phoneSignature;delete base.phoneBindingSignature;
  const scope=base.scope,tx=base.context.transactionId;
  const installer=durableInstall(directory,scope,client);
  try{
    const relay=await servePhoneRelay({transactionId:tx,expiresAt:base.context.expiresAt,receipt,
      approve:async response=>{
        p.exact(response,'type,transactionId,credentialId,signature,phoneBindingSignature');
        if(response.type!=='keyless-anchor-mobile-setup-response-test-v1'||response.transactionId!==tx||response.credentialId!==base.context.recoveryRecord.credentialId)throw Error('Wrong phone response');
        const complete={...base,phoneSignature:response.signature,phoneBindingSignature:response.phoneBindingSignature};
        // Validate against the original reviewed policy before persisting any plan.
        // The independent service rechecks against its own current policy.
        const verified=verifySetup(originalPolicy,{scope,phase:'active',generation:base.generation,revision:base.context.trustRevision},base.audience,complete);
        installer.save({scope,action:'prepare-setup',bundle:complete,nextDocument:verified.nextDocument});
        await installer.resume(checkpoint);
      }});
    return{url:relay.url,token:relay.token,close:async()=>{await relay.close();installer.close();}};
  }catch(error){installer.close();throw error;}
}
module.exports={serveDurablePhoneSetup};
