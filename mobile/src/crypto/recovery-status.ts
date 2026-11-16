import * as Crypto from 'expo-crypto';
import nacl from 'tweetnacl';
import { fromByteArray,toByteArray } from 'base64-js';
import { KEYLESS_SERVER } from '../config/server';
import { getKeylessIdentity } from './identity';
import { loadEnrollmentAuthority } from './enrollment-authority';

export type RecoveryStatus={status:'enabled'|'not-enabled'|'revoked';origin:string;expiresAt:number};
export function verifyRecoveryStatus(value:any,expected:{nonce:string;credentialId:string;publicKey:string;desktopDeviceId:string;appId:string;origin:string;authorityKey:string},now=Date.now()):RecoveryStatus {
  const p=value?.payload;
  if(!value||Object.keys(value).sort().join(',')!=='payload,signature'||!p||Object.keys(p).sort().join(',')!=='appId,credentialId,desktopDeviceId,expiresAt,issuedAt,nonce,origin,publicKey,status,type'||p.type!=='keyless-recovery-status-v1')throw Error('Invalid status');
  for(const field of ['nonce','credentialId','publicKey','desktopDeviceId','appId','origin'] as const)if(p[field]!==expected[field])throw Error('Wrong status scope');
  if(!['enabled','not-enabled','revoked'].includes(p.status)||!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||p.issuedAt>now+10000||p.expiresAt<=now||p.expiresAt-p.issuedAt!==60000||now-p.issuedAt>60000)throw Error('Stale status');
  const signature=toByteArray(value.signature),key=toByteArray(expected.authorityKey);
  if(signature.length!==64||key.length!==32||fromByteArray(signature)!==value.signature||!nacl.sign.detached.verify(new TextEncoder().encode(JSON.stringify(p)),signature,key))throw Error('Unverified status');
  return {status:p.status,origin:p.origin,expiresAt:p.expiresAt};
}
export async function getRecoveryStatus(signal:AbortSignal):Promise<RecoveryStatus>{
  const [identity,authority]=await Promise.all([getKeylessIdentity(),loadEnrollmentAuthority()]);
  if(signal.aborted)throw Error('Cancelled');
  const nonce=Array.from(Crypto.getRandomBytes(32),b=>b.toString(16).padStart(2,'0')).join('');
  const response=await fetch(KEYLESS_SERVER+'/recovery/status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({nonce,credentialId:identity.credentialId,publicKey:identity.publicKey}),signal});
  if(!response.ok)throw Error('Status unavailable');
  const value=await response.json();
  if(signal.aborted)throw Error('Cancelled');
  const current=await loadEnrollmentAuthority();
  if(JSON.stringify(current)!==JSON.stringify(authority))throw Error('Computer trust changed');
  const currentIdentity=await getKeylessIdentity();
  if(signal.aborted||currentIdentity.credentialId!==identity.credentialId||currentIdentity.publicKey!==identity.publicKey)throw Error('Phone identity changed');
  return verifyRecoveryStatus(value,{nonce,credentialId:identity.credentialId,publicKey:identity.publicKey,desktopDeviceId:authority.desktopDeviceId,appId:authority.appId,origin:authority.origin,authorityKey:authority.publicKey});
}
