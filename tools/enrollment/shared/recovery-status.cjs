'use strict';
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto');
const {createRecoveryStore}=require('./recovery-store.cjs');
function signRecoveryStatus(root,input,now=Date.now()){
  if(!input||Object.keys(input).sort().join(',')!=='credentialId,nonce,publicKey'||typeof input.credentialId!=='string'||!input.credentialId||input.credentialId.length>256||!/^\w{64}$/.test(input.nonce)||!/^[a-f0-9]{64}$/.test(input.nonce))throw Error('Invalid status request');
  const pub=Buffer.from(input.publicKey||'','base64');if(pub.length!==32||pub.toString('base64')!==input.publicKey)throw Error('Invalid phone key');
  const directory=path.join(root,'web-demo/.keyless');
  const read=file=>{const stat=fs.lstatSync(file);if(!stat.isFile()||stat.isSymbolicLink()||stat.size>65536)throw Error('Invalid local configuration');return fs.readFileSync(file);};
  const authority=JSON.parse(read(path.join(directory,'trusted-enrollment-desktop.json')));
  if(authority.version!==1||authority.appId!=='web-demo'||authority.origin!=='http://localhost:4000'||typeof authority.desktopDeviceId!=='string'||!authority.desktopDeviceId)throw Error('Wrong authority scope');
  const key=c.createPrivateKey(read(path.join(root,'desktop/.keyless/desktop-private.pem'))),spki=c.createPublicKey(key).export({format:'der',type:'spki'});
  const pinned=c.createPublicKey(authority.publicKey).export({format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!spki.equals(pinned)||c.createHash('sha256').update(spki).digest('hex')!==authority.publicKeyFingerprintSha256Spki)throw Error('Wrong desktop key');
  const state=createRecoveryStore(directory).snapshot();
  if(!state.credentials.some(p=>p.credentialId===input.credentialId&&p.publicKey===input.publicKey))throw Error('Unknown phone');
  const revoked=state.revoked.some(p=>p.credentialId===input.credentialId||p.publicKey===input.publicKey);
  const enabled=state.recovery.some(r=>r.credentialId===input.credentialId&&r.publicKey===input.publicKey&&r.appId===authority.appId&&r.origin===authority.origin&&r.desktopDeviceId===authority.desktopDeviceId);
  const payload={type:'keyless-recovery-status-v1',nonce:input.nonce,credentialId:input.credentialId,publicKey:input.publicKey,desktopDeviceId:authority.desktopDeviceId,appId:authority.appId,origin:authority.origin,status:revoked?'revoked':enabled?'enabled':'not-enabled',issuedAt:now,expiresAt:now+60000};
  return {payload,signature:c.sign(null,Buffer.from(JSON.stringify(payload)),key).toString('base64')};
}
module.exports={signRecoveryStatus};
