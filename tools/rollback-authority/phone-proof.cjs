'use strict';
// Diagnostic proof of possession only. Never enrolls, authorizes or writes trust.
const c=require('node:crypto'),p=require('./protocol.cjs');
function createPhoneProof({key,hostname,audience,scope,now=Date.now}){
 const pending=new Map();
 const endpoint='https://'+hostname+'/phone-proof';
 function challenge(input){
  p.exact(input,'publicKey,clientNonce');
  const raw=Buffer.from(input.publicKey||'','base64');
  if(raw.length!==32||raw.toString('base64')!==input.publicKey||!(/^[a-f0-9]{64}$/).test(input.clientNonce))throw Error('Invalid phone');
  for(const [id,item] of pending)if(item.expiresAt<=now())pending.delete(id);
  if(pending.size>=32)throw Error('Busy');
  const value={type:'keyless-phone-proof-challenge-v1',purpose:'diagnostic-only',audience,scope,endpoint,challengeId:c.randomUUID(),clientNonce:input.clientNonce,publicKey:input.publicKey,expiresAt:now()+60000};
  const envelope=p.seal(value,key);pending.set(value.challengeId,{...value,payload:envelope.payload});return envelope;
 }
 function approve(input){
  p.exact(input,'challengeId,signature');
  const item=pending.get(input.challengeId);
  if(!item||item.expiresAt<=now())throw Error('Expired or used');
  const publicKey=c.createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(item.publicKey,'base64')]),type:'spki',format:'der'});
  const bytes=Buffer.from(JSON.stringify({type:'keyless-phone-proof-approval-v1',challenge:item.payload}));
  const signature=Buffer.from(input.signature||'','base64');
  if(signature.length!==64||signature.toString('base64')!==input.signature||!c.verify(null,bytes,publicKey,signature))throw Error('Invalid phone proof');
  pending.delete(input.challengeId);
  return p.seal({type:'keyless-phone-proof-receipt-v1',purpose:'diagnostic-only',audience,scope,challengeHash:p.hash(item.payload),clientNonce:item.clientNonce,publicKey:item.publicKey,verifiedAt:now()},key);
 }
 return{challenge,approve};
}
function phoneProofHandler({key,hostname,audience,scope}){
 const proof=createPhoneProof({key,hostname,audience,scope});let count=0,start=Date.now();
 return async(req,res)=>{
  const reply=(status,value={})=>{res.setHeader('Cache-Control','no-store');res.setHeader('Content-Type','application/json');res.setHeader('X-Content-Type-Options','nosniff');if(status!==200)res.setHeader('Connection','close');res.writeHead(status);res.end(JSON.stringify(value));};
  if(Date.now()-start>=60000){start=Date.now();count=0;}
  if(++count>60)return reply(429);
  if(req.method!=='POST'||req.headers.host!==hostname||req.headers.origin||req.headers['x-forwarded-proto']!=='https'||req.headers['content-type']!=='application/json'||req.headers['content-encoding'])return reply(400);
  const length=req.headers['content-length'];if(length&&(!/^\d+$/.test(length)||Number(length)>2048))return reply(413);
  if(!['/phone-proof/challenge','/phone-proof/approve'].includes(req.url))return reply(404);
  req.setTimeout(5000,()=>req.destroy());
  try{let size=0;const chunks=[];for await(const chunk of req){size+=chunk.length;if(size>2048)return reply(413);chunks.push(chunk);}const input=JSON.parse(Buffer.concat(chunks).toString('utf8'));reply(200,req.url.endsWith('/challenge')?proof.challenge(input):proof.approve(input));}
  catch{if(!res.destroyed&&!res.headersSent)reply(400);}
 };
}
module.exports={createPhoneProof,phoneProofHandler};
