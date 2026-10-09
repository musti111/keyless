'use strict';
const c=require('node:crypto');
function renderHandler({authority,hostname,accessToken}){
 if(!/^[a-z0-9-]+\.onrender\.com$/.test(hostname)||!/^[a-f0-9]{64}$/.test(accessToken))throw Error('Invalid Render fixture settings');
 const secret=Buffer.from('Bearer '+accessToken);let count=0,start=Date.now();
 return async(req,res)=>{
  res.setHeader('Cache-Control','no-store');res.setHeader('Content-Type','application/json');res.setHeader('X-Content-Type-Options','nosniff');
  const reply=(status,value={})=>{if(status>=400)res.setHeader('Connection','close');res.writeHead(status);res.end(JSON.stringify(value));};
  // Render health checks need no credentials and reveal no account state.
  if(req.method==='GET'&&req.url==='/healthz')return reply(200,{status:'up'});
  if(Date.now()-start>=60000){count=0;start=Date.now();}
  if(++count>60)return reply(429);
  const provided=Buffer.from(req.headers.authorization||'');
  if(provided.length!==secret.length||!c.timingSafeEqual(provided,secret))return reply(401);
  // Forwarded-proto is only meaningful behind Render's ingress. It is not
  // authentication; the bearer token and signed RPC request remain required.
  if(req.method!=='POST'||req.url!=='/rpc'||req.headers.host!==hostname||req.headers.origin||req.headers['x-forwarded-proto']!=='https'||req.headers['content-type']!=='application/json'||req.headers['content-encoding'])return reply(400);
  const length=req.headers['content-length'];
  if(length&&(!/^\d+$/.test(length)||Number(length)>16384))return reply(413);
  req.setTimeout(5000,()=>req.destroy());
  try{
   let size=0;const chunks=[];
   for await(const part of req){size+=part.length;if(size>16384)return reply(413);chunks.push(part);}
   reply(200,authority.handle(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
  }catch{if(!res.destroyed&&!res.headersSent)reply(400);}
 };
}
module.exports={renderHandler};
