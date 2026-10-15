'use strict';
// Disposable browser access only. Never grants access to the Keyless account/RPC.
const c=require('node:crypto'),p=require('./protocol.cjs');
const COOKIE='__Host-keyless-disposable';
function publicKey(value){
 if(typeof value!=='string'||Buffer.from(value,'base64').length!==32||Buffer.from(value,'base64').toString('base64')!==value)throw Error('Configured test phone public key required');
 return c.createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(value,'base64')]),format:'der',type:'spki'});
}
function createBrowserSignin({key,hostname,audience,scope,phonePublicKey,authorizePhone=null,now=Date.now}){
 const phone=publicKey(phonePublicKey),sessions=new Map(),endpoint='https://'+hostname+'/browser-test';
 function trust(){
  if(authorizePhone===null)return null;
  if(typeof authorizePhone!=='function')throw Error('Invalid trust provider');
  const current=authorizePhone(scope,phonePublicKey);
  p.exact(current,'scope,credentialId,publicKey,generation,revision');
  if(current.scope!==scope||current.publicKey!==phonePublicKey||typeof current.credentialId!=='string'||!current.credentialId||!Number.isSafeInteger(current.generation)||current.generation<0)throw Error('Invalid trust decision');
  p.revision(current.revision);return JSON.stringify(current);
 }
 function checkTrust(s){try{if(trust()!==s.trust)throw Error('Account trust changed');}catch(error){for(const[token,value]of sessions)if(value===s)sessions.delete(token);throw error;}}
 function prune(){for(const [token,s]of sessions)if(now()>=s.expiresAt)sessions.delete(token);}
 function session(token){prune();const s=sessions.get(token);if(!s)throw Error('Expired browser');checkTrust(s);return s;}
 function start(oldToken){prune();if(oldToken)sessions.delete(oldToken);if(sessions.size>=32)throw Error('Test capacity reached');
  const currentTrust=trust();
  const token=c.randomBytes(32).toString('hex'),code=c.randomBytes(8).toString('hex');
  sessions.set(token,{trust:currentTrust,code,expiresAt:now()+120000,approved:false});return{token,code,expiresAt:now()+120000};
 }
 function challenge(input){p.exact(input,'publicKey,clientNonce,code');if(input.publicKey!==phonePublicKey||typeof input.clientNonce!=='string'||typeof input.code!=='string'||! /^[a-f0-9]{64}$/.test(input.clientNonce)||! /^[a-f0-9]{16}$/.test(input.code))throw Error('Wrong phone or code');
  prune();const entry=[...sessions].find(([,s])=>s.code===input.code);if(!entry)throw Error('Expired code');const[token,s]=entry;checkTrust(s);
  if(s.approved||s.payload)throw Error('Request already claimed; restart in browser');
  const value={type:'keyless-browser-test-challenge-v1',purpose:'disposable-browser-signin',audience,scope,endpoint,challengeId:c.randomUUID(),clientNonce:input.clientNonce,publicKey:phonePublicKey,code:input.code,browserBinding:p.hash(token),expiresAt:Math.min(s.expiresAt,now()+60000)};
  s.challengeId=value.challengeId;s.payload=JSON.stringify(value);s.challengeExpiry=value.expiresAt;
  return p.seal(value,key);
 }
 function approve(input){p.exact(input,'challengeId,signature');prune();const entry=[...sessions].find(([,s])=>s.challengeId===input.challengeId);if(!entry)throw Error('Unknown request');const[,s]=entry;checkTrust(s);
  if(s.approved||now()>=s.challengeExpiry||typeof input.signature!=='string')throw Error('Expired or used request');
  const sig=Buffer.from(input.signature,'base64');if(sig.length!==64||sig.toString('base64')!==input.signature||!c.verify(null,Buffer.from(JSON.stringify({type:'keyless-browser-test-approval-v1',challenge:s.payload})),phone,sig))throw Error('Unverified phone');
  const ch=JSON.parse(s.payload),receipt=p.seal({type:'keyless-browser-test-receipt-v1',purpose:'disposable-browser-signin',audience,scope,challengeHash:p.hash(s.payload),clientNonce:ch.clientNonce,publicKey:phonePublicKey,verifiedAt:now()},key);
  s.approved=true;s.expiresAt=now()+300000;return receipt;
 }
 return{start,challenge,approve,status(token){const s=session(token);return{approved:s.approved,expiresAt:s.expiresAt};},content(token){if(!session(token).approved)throw Error('Phone approval required');return{message:'Disposable account opened. No real account data is available here.'};},logout(token){sessions.delete(token);}};
}
const HTML='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Keyless disposable sign-in</title><body><main><h1>Disposable browser sign-in</h1><p>This test opens an empty test account for this browser only. It does not sign in to your real account.</p><button id="start">Start a test sign-in</button><p id="message" role="status">Ready.</p><p id="code"></p><button id="logout">Cancel / sign out</button></main><script src="/browser-test/ui.js" defer></script></body></html>';
const JS=`'use strict';const message=document.getElementById('message'),code=document.getElementById('code');let timer,version=0,busy=false;
async function post(route){const r=await fetch('/browser-test/'+route,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',credentials:'same-origin',redirect:'error'});if(!r.ok)throw Error('Request expired or unavailable. Start a new test.');return r.json();}
async function poll(v){try{const s=await post('status');if(v!==version)return;if(s.approved){const body=await post('content');if(v!==version)return;code.textContent='';message.textContent=body.message;timer=setTimeout(()=>poll(v),3000);}else timer=setTimeout(()=>poll(v),3000);}catch(e){if(v===version){message.textContent=e.message;code.textContent='';}}}
document.getElementById('start').onclick=async()=>{if(busy)return;busy=true;const v=++version;clearTimeout(timer);code.textContent='';try{const s=await post('start');if(v!==version)return;code.textContent=s.code;message.textContent='In the iPhone Hosted Test screen, enter this code under Browser sign-in test. Approve only a request you started here. Code expires in two minutes.';poll(v);}catch(e){if(v===version)message.textContent=e.message;}finally{busy=false;}};
document.getElementById('logout').onclick=async()=>{if(busy)return;busy=true;++version;clearTimeout(timer);code.textContent='';message.textContent='Signing out…';try{await post('logout');message.textContent='Signed out / cancelled.';}catch(e){message.textContent=e.message;}finally{busy=false;}};`;
function browserSigninHandler(options){
 const state=createBrowserSignin(options),origin='https://'+options.hostname;let windowStart=0,count=0;
 return async(req,res)=>{
  res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  const end=(status,value,type='application/json')=>{res.writeHead(status,{'Content-Type':type});res.end(type==='application/json'?JSON.stringify(value):value);};
  if(req.headers.host!==options.hostname||req.headers['x-forwarded-proto']!=='https')return end(400,{});
  if(req.method==='GET'&&req.url==='/browser-test')return end(200,HTML,'text/html; charset=utf-8');
  if(req.method==='GET'&&req.url==='/browser-test/ui.js')return end(200,JS,'application/javascript');
  if(Date.now()-windowStart>=60000){windowStart=Date.now();count=0;}if(++count>120)return end(429,{});
  const phone=req.url==='/browser-test/challenge'||req.url==='/browser-test/approve';
  if(req.method!=='POST'||req.headers['content-type']!=='application/json'||req.headers['content-encoding']||(phone?!!req.headers.origin:req.headers.origin!==origin))return end(400,{});
  const length=req.headers['content-length'];if(length!==undefined&&(!/^\d+$/.test(length)||Number(length)>2048))return end(413,{});
  try{
   req.setTimeout(5000,()=>req.destroy());const chunks=[];let size=0;for await(const chunk of req){size+=chunk.length;if(size>2048)throw Error('Oversized');chunks.push(Buffer.from(chunk));}
   const input=JSON.parse(Buffer.concat(chunks).toString('utf8'));
   if(phone)return end(200,req.url.endsWith('/challenge')?state.challenge(input):state.approve(input));
   p.exact(input,'');const cookies=(req.headers.cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+'='));
   const token=cookies.length===1?cookies[0].slice(COOKIE.length+1):undefined;
   const cookie=value=>res.setHeader('Set-Cookie',COOKIE+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+(value?'300':'0'));
   if(req.url==='/browser-test/start'){const result=state.start(token);cookie(result.token);return end(200,{code:result.code,expiresAt:result.expiresAt});}
   if(req.url==='/browser-test/status')return end(200,state.status(token));
   if(req.url==='/browser-test/content')return end(200,state.content(token));
   if(req.url==='/browser-test/logout'){state.logout(token);cookie('');return end(200,{signedOut:true});}
   return end(404,{});
  }catch{return end(400,{error:'Test request rejected or expired'});}
 };
}
module.exports={createBrowserSignin,browserSigninHandler};
