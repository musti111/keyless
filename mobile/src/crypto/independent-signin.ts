import * as SecureStore from 'expo-secure-store';
import * as LocalAuthentication from 'expo-local-authentication';
import nacl from 'tweetnacl';
import {fromByteArray,toByteArray} from 'base64-js';
import {INDEPENDENT_VERIFIER_KEY} from './independent-verifier-pin';
function exact(x:any,keys:string){if(!x||typeof x!=='object'||Array.isArray(x)||Object.keys(x).sort().join(',')!==keys.split(',').sort().join(','))throw Error('Invalid request');}
function decode(x:string,n:number){if(typeof x!=='string')throw Error('Invalid encoding');const v=toByteArray(x);if(v.length!==n||fromByteArray(v)!==x)throw Error('Invalid encoding');return v;}
function unseal(x:any){exact(x,'payload,signature');if(typeof x.payload!=='string'||x.payload.length>4096||!nacl.sign.detached.verify(new TextEncoder().encode(x.payload),decode(x.signature,64),decode(INDEPENDENT_VERIFIER_KEY,32)))throw Error('Unverified website');return JSON.parse(x.payload);}
export async function reviewIndependentSignin(encoded:string){
 if(typeof encoded!=='string'||encoded.length>6000)throw Error('Invalid request');
 const request=unseal(JSON.parse(encoded));exact(request,'type,endpoint,challenge');
 if(request.type!=='keyless-physical-verifier-request-v1')throw Error('Wrong request');
 const match=/^http:\/\/(\d+\.\d+\.\d+\.\d+):4318\/approve$/.exec(request.endpoint);
 if(!match)throw Error('Expected local test server');
 const octets=match[1].split('.').map(Number);
 if(octets.some((n:number)=>n>255)||!(octets[0]===10||(octets[0]===192&&octets[1]===168)||(octets[0]===172&&octets[1]>=16&&octets[1]<=31)))throw Error('Expected private network');
 const ch=request.challenge;exact(ch,'type,scope,audience,origin,credentialId,revision,generation,nonce,expiresAt');
 if(ch.type!=='keyless-independent-signin-demo-v1'||ch.audience!=='fixture-physical-website'||!/^fixture:[a-f0-9-]{36}$/.test(ch.scope)||ch.origin!=='http://127.0.0.1:4318'||ch.generation!==0||!/^[a-f0-9]{64}$/.test(ch.revision)||!/^[a-f0-9]{64}$/.test(ch.nonce)||!Number.isSafeInteger(ch.expiresAt)||ch.expiresAt>Date.now()+65000)throw Error('Wrong test context');
 const id=await SecureStore.getItemAsync('keyless_credential_id'),pub=await SecureStore.getItemAsync('keyless_public_key');
 if(!id||!pub||ch.credentialId!==id)throw Error('This request is for another phone');decode(pub,32);
 let cancelled=false,attempted=false;const controller=new AbortController();
 const check=()=>{if(cancelled||Date.now()>=ch.expiresAt)throw Error('Cancelled or expired');};check();
 return {origin:ch.origin,computer:match[1],expiresAt:ch.expiresAt,cancel(){cancelled=true;controller.abort();},async approve(){
  if(attempted)throw Error('Start a new request');attempted=true;check();let secret:Uint8Array|undefined;
  try{
   if(!await LocalAuthentication.hasHardwareAsync()||!await LocalAuthentication.isEnrolledAsync())throw Error('Biometrics required');check();
   const auth=await LocalAuthentication.authenticateAsync({promptMessage:'Approve empty Keyless test account',cancelLabel:'Cancel',disableDeviceFallback:true,fallbackLabel:'',biometricsSecurityLevel:'strong'});
   check();if(!auth.success)throw Error('Approval cancelled');
   if(await SecureStore.getItemAsync('keyless_credential_id')!==id||await SecureStore.getItemAsync('keyless_public_key')!==pub)throw Error('Phone identity changed');check();
   const value=await SecureStore.getItemAsync('keyless_private_key');check();if(!value)throw Error('Phone key unavailable');
   secret=decode(value,64);const signature=nacl.sign.detached(new TextEncoder().encode(JSON.stringify(ch)),secret);
   if(!nacl.sign.detached.verify(new TextEncoder().encode(JSON.stringify(ch)),signature,decode(pub,32)))throw Error('Phone key mismatch');secret.fill(0);secret=undefined;check();
   const timer=setTimeout(()=>controller.abort(),8000);
   try{
    const reply=await fetch(request.endpoint,{method:'POST',credentials:'omit',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify({nonce:ch.nonce,signature:fromByteArray(signature)}),signal:controller.signal});check();
    if(!reply.ok||reply.url!==request.endpoint||reply.headers.get('content-type')?.split(';')[0]!=='application/json')throw Error('Website did not confirm');
    const body=await reply.text();check();if(body.length>6000)throw Error('Oversized reply');const receipt=unseal(JSON.parse(body));exact(receipt,'type,nonce,scope,acceptedAt');
    if(receipt.type!=='keyless-physical-verifier-receipt-v1'||receipt.nonce!==ch.nonce||receipt.scope!==ch.scope||!Number.isSafeInteger(receipt.acceptedAt)||Math.abs(Date.now()-receipt.acceptedAt)>30000)throw Error('Unrelated receipt');
   }finally{clearTimeout(timer);}
  }finally{secret?.fill(0);}
 }};
}
