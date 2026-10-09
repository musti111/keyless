'use strict';
// Private-test TLS adapter. Loopback only until deployment provisioning is ready.
const https=require('node:https'),c=require('node:crypto');
async function serveTlsAuthority({authority,key,cert,hostname,accessToken,requestsPerMinute=60}){
  if(!/^[a-z0-9]+(?:[.-][a-z0-9]+)+$/.test(hostname)||!/^([a-f0-9]{64})$/.test(accessToken)||!Number.isSafeInteger(requestsPerMinute)||requestsPerMinute<1||requestsPerMinute>600)throw Error('Invalid private-test listener configuration');
  const expected=Buffer.from('Bearer '+accessToken);let windowStart=Date.now(),count=0;
  const server=https.createServer({key,cert,minVersion:'TLSv1.2',maxHeaderSize:8192},async(req,res)=>{
    res.setHeader('Cache-Control','no-store');res.setHeader('Content-Type','application/json');res.setHeader('X-Content-Type-Options','nosniff');
    const refuse=status=>{res.setHeader('Connection','close');res.writeHead(status);res.end('{}');};
    if(Date.now()-windowStart>=60000){windowStart=Date.now();count=0;}
    if(++count>requestsPerMinute)return refuse(429);
    const supplied=Buffer.from(req.headers.authorization||'');
    if(supplied.length!==expected.length||!c.timingSafeEqual(supplied,expected))return refuse(401);
    if(req.method!=='POST'||req.url!=='/rpc'||req.headers.host!==hostname||req.headers.origin||req.headers['content-type']!=='application/json'||req.headers['content-encoding'])return refuse(400);
    if(req.headers['content-length']&&(!/^\d+$/.test(req.headers['content-length'])||Number(req.headers['content-length'])>16384))return refuse(413);
    req.setTimeout(5000,()=>req.destroy());
    try{
      let length=0;const chunks=[];
      for await(const chunk of req){length+=chunk.length;if(length>16384)return refuse(413);chunks.push(chunk);}
      const result=authority.handle(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      res.end(JSON.stringify(result));
    }catch{if(!res.destroyed&&!res.headersSent)refuse(400);}
  });
  server.maxConnections=32;server.requestTimeout=5000;server.headersTimeout=5000;server.keepAliveTimeout=1000;server.maxRequestsPerSocket=20;
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  return server;
}
module.exports={serveTlsAuthority};
