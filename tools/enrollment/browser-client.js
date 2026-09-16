'use strict';
const base='/keyless-enrollment-test';
const status=document.getElementById('status');
const button=document.getElementById('approve');
let context,client;
function fail(message){status.textContent=message;button.disabled=true;}
async function readExistingClient(){
  const names=await indexedDB.databases();
  if(!names.some(db=>db.name==='keyless-browser-agent-v1'))throw Error('Open this page in your already registered Chrome profile.');
  const db=await new Promise((resolve,reject)=>{
    const request=indexedDB.open('keyless-browser-agent-v1');
    request.onupgradeneeded=()=>{request.transaction.abort();reject(Error('Existing browser key required.'));};
    request.onerror=()=>reject(Error('Could not read the saved browser key.'));
    request.onsuccess=()=>resolve(request.result);
  });
  try{return await new Promise((resolve,reject)=>{
    const tx=db.transaction('client','readonly');const request=tx.objectStore('client').get('active');
    request.onsuccess=()=>resolve(request.result);request.onerror=()=>reject(Error('Could not read the saved browser key.'));
  });}finally{db.close();}
}
async function initialize(){
  if(location.origin!=='http://localhost:4000')throw Error('Use http://localhost:4000/keyless-enrollment-test');
  const response=await fetch(base+'/context',{cache:'no-store'});if(!response.ok)throw Error('Test session unavailable.');
  const data=await response.json();context=data.request.context;
  client=await readExistingClient();
  if(!client||client.clientId!==data.clientId||client.origin!==location.origin||
    !(client.privateKey instanceof CryptoKey)||client.privateKey.type!=='private'||client.privateKey.extractable||
    client.privateKey.algorithm.name!=='ECDSA'||client.privateKey.algorithm.namedCurve!=='P-256'||!client.privateKey.usages.includes('sign'))throw Error('This profile does not contain the registered non-exportable browser key.');
  const key=await crypto.subtle.importKey('jwk',client.publicKeyJwk,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
  const spki=await crypto.subtle.exportKey('spki',key); // PUBLIC key only.
  const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',spki)),byte=>byte.toString(16).padStart(2,'0')).join('');
  if(hash!==context.browserKeyFingerprint)throw Error('Saved browser public key differs from the registered key.');
  document.getElementById('qr').src=base+'/request.svg';
  status.textContent='Saved browser key found. Scan the QR in Keyless → M → Review phone setup → Scan setup QR.';
  button.disabled=false;
}
button.addEventListener('click',async()=>{
  button.disabled=true;
  try{
    if(!context||Date.now()>=context.expiresAt)throw Error('Test expired. Start a fresh test in the Windows terminal.');
    const response=JSON.parse(document.getElementById('response').value);
    if(response.type!=='keyless-enrollment-phone-response-v1'||response.transactionId!==context.transactionId)throw Error('Paste the phone response for this QR code.');
    const candidate=response.candidate;
    if(!candidate||typeof candidate.credentialId!=='string'||typeof candidate.publicKey!=='string')throw Error('Invalid phone response.');
    const enrollment=JSON.stringify({type:'keyless-first-phone-enrollment-v1',transactionId:context.transactionId,nonce:context.nonce,
      expiresAt:context.expiresAt,appId:context.appId,origin:context.origin,desktopDeviceId:context.desktopDeviceId,
      browserKeyFingerprint:context.browserKeyFingerprint,credentialId:candidate.credentialId,phonePublicKey:candidate.publicKey});
    const bytes=new TextEncoder().encode(JSON.stringify({type:'keyless-enrollment-browser-v1',enrollment}));
    const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},client.privateKey,bytes);
    const browserSignature=btoa(String.fromCharCode(...new Uint8Array(signature)));
    status.textContent='Browser proof sent. Check the Windows terminal to compare and approve the phone fingerprint.';
    const result=await fetch(base+'/respond',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({clientId:client.clientId,response,browserSignature,code:document.getElementById('code').value.trim()})});
    if(!result.ok)throw Error('Enrollment test was refused, cancelled or expired. Start a fresh test.');
    const body=await result.json();if(body.status!=='enrolled')throw Error('No enrollment confirmation received.');
    document.getElementById('response').value='';document.getElementById('code').value='';
    status.textContent='PASS: saved browser key, phone proof and local desktop approval verified. A disposable enrollment was saved. Your live account is unchanged.';
  }catch(error){fail(error instanceof SyntaxError?'The phone response is not valid JSON.':error.message||'Test failed.');}
});
void initialize().catch(error=>fail(error.message||'Browser test unavailable.'));
