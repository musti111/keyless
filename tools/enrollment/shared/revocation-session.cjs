'use strict';
const c = require('node:crypto');
const { verifyRecoveryCode } = require('./recovery-code.cjs');
const fp = key => c.createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex');
const bytes = (role, context) => Buffer.from(JSON.stringify({type:'keyless-phone-revocation-'+role+'-v1',context}));
function createRevocationSession({authority,privateKey,registeredBrowser,store,recoveryId,approveLocally,now=Date.now}) {
  if(authority?.purpose!=='keyless-local-recovery-v1'||authority.version!==1||authority.origin!=='http://localhost:4000')throw Error('Recovery authority required');
  const desktop=c.createPublicKey(authority.publicKey);
  if(desktop.asymmetricKeyType!=='ed25519'||fp(desktop)!==authority.publicKeyFingerprintSha256Spki||fp(c.createPublicKey(privateKey))!==fp(desktop))throw Error('Invalid authority');
  const jwk=registeredBrowser?.publicKeyJwk;
  if(registeredBrowser?.version!==1||registeredBrowser.origin!==authority.origin||typeof registeredBrowser.clientId!=='string'||!registeredBrowser.clientId||jwk?.kty!=='EC'||jwk.crv!=='P-256'||'d' in jwk||typeof approveLocally!=='function')throw Error('Browser and local approval required');
  const browser=c.createPublicKey({key:jwk,format:'jwk'}),state=store.snapshot(),old=state.recovery.find(r=>r.id===recoveryId);
  if(!old||['appId','origin','desktopDeviceId'].some(k=>old[k]!==authority[k])||state.revoked.some(p=>p.credentialId===old.credentialId))throw Error('No active recoverable phone');
  const context=Object.freeze({operation:'revoke',transactionId:c.randomUUID(),nonce:c.randomBytes(32).toString('base64url'),expiresAt:now()+300000,
    appId:old.appId,origin:old.origin,desktopDeviceId:old.desktopDeviceId,browserKeyFingerprint:fp(browser),trustRevision:state.revision,recoveryId,oldCredentialId:old.credentialId});
  const desktopSignature=c.sign(null,bytes('desktop',context),privateKey);
  const cookie=c.randomBytes(32).toString('base64url'),controller=new AbortController();let used=false,attempts=0;
  const check=()=>{if(controller.signal.aborted||now()>=context.expiresAt)throw Error('Expired or cancelled');};
  return {cookie,publicContext:{context,clientId:registeredBrowser.clientId},cancel(){used=true;controller.abort();},async submit(body,supplied,origin){
    check();if(used||attempts>=5||supplied!==cookie||origin!==authority.origin||body?.clientId!==registeredBrowser.clientId)throw Error('Original browser required');attempts++;
    const sig=Buffer.from(typeof body.browserSignature==='string'?body.browserSignature:'','base64');
    if(sig.length!==64||sig.toString('base64')!==body.browserSignature||!c.verify('sha256',bytes('browser',context),{key:browser,dsaEncoding:'ieee-p1363'},sig)||!c.verify(null,bytes('desktop',context),desktop,desktopSignature))throw Error('Invalid proof');
    if(store.snapshot().revision!==state.revision)throw Error('Trust changed');used=true;let approval;
    try{approval=await approveLocally({context},controller.signal);check();
      if(approval?.confirmed!==true||!verifyRecoveryCode(old,approval.code))throw Error('Local approval refused');
      const result=store.revoke({recoveryId,code:approval.code},state.revision);return {status:result.status,credentialId:old.credentialId};
    }finally{if(approval)approval.code='';}
  }};
}
module.exports={createRevocationSession,bytes};
