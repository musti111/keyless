'use strict';
const base='/keyless-add-phone';
const status=document.getElementById('status');
const button=document.getElementById('approve');
let context,client,candidate;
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
  if(location.origin!=='http://localhost:4000')throw Error('Use http://localhost:4000/keyless-add-phone');
  const response=await fetch(base+'/context',{cache:'no-store'});if(!response.ok)throw Error('Test session unavailable.');
  const data=await response.json();context=data.context;candidate=data.candidate;
  if(data.fixturePhoneResponse){document.getElementById('response').value=JSON.stringify(data.fixturePhoneResponse);document.getElementById('response').readOnly=true;}
  client=await readExistingClient();
  if(!client||client.clientId!==data.clientId||client.origin!==location.origin||
    !(client.privateKey instanceof CryptoKey)||client.privateKey.type!=='private'||client.privateKey.extractable||
    client.privateKey.algorithm.name!=='ECDSA'||client.privateKey.algorithm.namedCurve!=='P-256'||!client.privateKey.usages.includes('sign'))throw Error('This profile does not contain the registered non-exportable browser key.');
  const key=await crypto.subtle.importKey('jwk',client.publicKeyJwk,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
  const spki=await crypto.subtle.exportKey('spki',key); // PUBLIC key only.
  const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',spki)),byte=>byte.toString(16).padStart(2,'0')).join('');
  if(hash!==context.browserKeyFingerprint)throw Error('Saved browser public key differs from the registered key.');
  document.getElementById('qr').src=base+'/new-phone.svg';
  document.getElementById('existing-qr').src=base+'/existing-phone.svg';
  document.getElementById('candidate').textContent='New phone: '+candidate.credentialId+'; authorizing phone: '+context.authorizingCredentialId;
  status.textContent='Scan the first QR with the new phone and the second with the trusted phone. Use Add another phone in Keyless on each device.';
  button.disabled=false;
}
button.addEventListener('click',async()=>{
  button.disabled=true;
  try{
    if(!context||Date.now()>=context.expiresAt)throw Error('Test expired. Start a fresh test in the Windows terminal.');
    const phoneResponse=JSON.parse(document.getElementById('response').value);
    const existingPhoneResponse=JSON.parse(document.getElementById('existing-response').value);
    for(const [response,role] of [[phoneResponse,'phone'],[existingPhoneResponse,'existing-phone']]){
      if(response.type!=='keyless-add-phone-response-v1'||response.role!==role||response.transactionId!==context.transactionId||response.authorizingCredentialId!==context.authorizingCredentialId||response.candidate?.credentialId!==candidate.credentialId||response.candidate?.publicKey!==candidate.publicKey)throw Error('Both responses must match this addition and their phone roles.');
    }
    const addition=JSON.stringify({type:'keyless-add-phone-v1',transactionId:context.transactionId,nonce:context.nonce,
      expiresAt:context.expiresAt,appId:context.appId,origin:context.origin,desktopDeviceId:context.desktopDeviceId,
      browserKeyFingerprint:context.browserKeyFingerprint,trustRevision:context.trustRevision,authorizingCredentialId:context.authorizingCredentialId,credentialId:candidate.credentialId,phonePublicKey:candidate.publicKey});
    const bytes=new TextEncoder().encode(JSON.stringify({type:'keyless-add-phone-browser-v1',addition}));
    const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},client.privateKey,bytes);
    const browserSignature=btoa(String.fromCharCode(...new Uint8Array(signature)));
    status.textContent='Browser proof sent. Check the Windows terminal to compare and approve the phone fingerprint.';
    const result=await fetch(base+'/respond',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({clientId:client.clientId,phoneResponse,existingPhoneResponse,browserSignature,code:document.getElementById('code').value.trim()})});
    if(!result.ok)throw Error('Enrollment test was refused, cancelled or expired. Start a fresh test.');
    const body=await result.json();if(body.status!=='added')throw Error('No enrollment confirmation received.');
    document.getElementById('response').value='';document.getElementById('existing-response').value='';document.getElementById('code').value='';
    status.textContent='Phone addition verified and saved in the setup trust store. Follow the local terminal instructions before signing in.';
  }catch(error){fail(error instanceof SyntaxError?'The phone response is not valid JSON.':error.message||'Test failed.');}
});
void initialize().catch(error=>fail(error.message||'Browser test unavailable.'));
