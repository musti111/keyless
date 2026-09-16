import nacl from 'tweetnacl';
import { fromByteArray, toByteArray } from 'base64-js';
import * as Crypto from 'expo-crypto';
import { loadEnrollmentAuthority } from './enrollment-authority';
import { createAdditionalPhoneApproval, AdditionalPhoneContext } from './additional-phone';

export async function reviewAdditionalPhoneRequest(encoded:string) {
  if(typeof encoded!=='string'||encoded.length>4096)throw Error('Invalid request');
  const source=JSON.parse(encoded);
  if(!source||source.type!=='keyless-add-phone-request-v1'||!['phone','existing-phone'].includes(source.role)||
    Object.keys(source).sort().join(',')!=='candidate,context,role,signature,type')throw Error('Invalid addition request');
  if(!source.context||Object.keys(source.context).sort().join(',')!=='appId,authorizingCredentialId,browserKeyFingerprint,desktopDeviceId,expiresAt,nonce,origin,transactionId,trustRevision'||
    !source.candidate||Object.keys(source.candidate).sort().join(',')!=='credentialId,publicKey')throw Error('Invalid addition context');
  const authority=await loadEnrollmentAuthority();
  const context:AdditionalPhoneContext=source.context;
  if(context.appId!==authority.appId||context.origin!==authority.origin||context.desktopDeviceId!==authority.desktopDeviceId)throw Error('Wrong computer or website');
  const signature=toByteArray(source.signature);
  if(signature.length!==64||fromByteArray(signature)!==source.signature)throw Error('Invalid signature');
  const message=new TextEncoder().encode(JSON.stringify({type:source.type,role:source.role,context:source.context,candidate:source.candidate}));
  if(!nacl.sign.detached.verify(message,signature,toByteArray(authority.publicKey)))throw Error('Unverified computer request');
  const approval=createAdditionalPhoneApproval(context,source.candidate,source.role);
  const digest=await Crypto.digest(Crypto.CryptoDigestAlgorithm.SHA256,new Uint8Array(toByteArray(approval.candidate.publicKey)));
  if(Date.now()>=approval.context.expiresAt)throw Error('Expired addition');
  return {...approval,fingerprint:Array.from(new Uint8Array(digest),byte=>byte.toString(16).padStart(2,'0')).join('')};
}
