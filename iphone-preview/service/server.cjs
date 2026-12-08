const c=require('node:crypto'),http=require('node:http');
const random=()=>c.randomBytes(32).toString('hex');
function service(origin,now=Date.now){
 if(!origin||new URL(origin).origin!==origin||!origin.startsWith('https://'))throw Error('Set BETA_ORIGIN to the public HTTPS origin');
 const sessions=new Map(),pending=new Map();
 function remove(id){const s=sessions.get(id);if(s)pending.delete(s.nonce);sessions.delete(id)}
 function route(method,url,headers,body){
  const id=/\b__Host-beta=([a-f0-9]{64})\b/.exec(headers.cookie||'')?.[1];
  for(const [k,v] of sessions)if(v.until<=now())remove(k);
  const s=sessions.get(id);
  if(method==='GET'&&url==='/status')return [200,{state:s?.state||'signed out',account:s?.account}];
  if(method!=='POST'||headers['content-type']!=='application/json')return [404,{}];
  if(url==='/approve'){
   if(!body||typeof body.nonce!=='string'||!/^.{44}$/.test(body.key)||typeof body.key!=='string'||typeof body.signature!=='string'||body.signature.length!==88)return [400,{}];
   const item=pending.get(body.nonce);
   if(!item)return [409,{}];
   const raw=Buffer.from(body.key,'base64');
   if(raw.length!==32||raw.toString('base64')!==body.key)return [400,{}];
   const key=c.createPublicKey({format:'jwk',key:{kty:'OKP',crv:'Ed25519',x:raw.toString('base64url')}});
   if(!c.verify(null,Buffer.from(item.payload),key,Buffer.from(body.signature,'base64')))return [403,{}];
   pending.delete(item.nonce);
   item.state='signed in';item.until=now()+300000;
   item.account=c.createHash('sha256').update(raw).digest('hex').slice(0,16);
   return [200,{account:item.account}];
  }
  if(headers.origin!==origin)return [403,{}];
  if(url==='/logout'){remove(id);return [200,{},'__Host-beta=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0']}
  if(url!=='/start')return [404,{}];
  remove(id);
  if(sessions.size>=200)return [429,{}];
  const token=random(),nonce=random(),until=now()+60000;
  const payload=JSON.stringify({type:'keyless-empty-beta-v1',origin,nonce,until});
  const item={nonce,until,payload,state:'waiting'};
  sessions.set(token,item);pending.set(nonce,item);
  return [200,{payload},'__Host-beta='+token+'; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=360'];
 }
 return route;
}
module.exports=service;
if(require.main===module){
 const route=service(process.env.BETA_ORIGIN||('https://'+process.env.RENDER_EXTERNAL_HOSTNAME)),qr=require('qrcode');
 http.createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store');res.setHeader('Content-Security-Policy',"default-src 'none'; img-src data:; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
  try{
   if(req.method==='GET'&&['/','/app.js'].includes(req.url)){
    res.setHeader('Content-Type',req.url==='/'?'text/html; charset=utf-8':'application/javascript');
    return res.end(require('fs').readFileSync(__dirname+(req.url==='/'?'/index.html':'/app.js')));
   }
   let input='';for await(const b of req){input+=b;if(input.length>2048){res.writeHead(413);return res.end()}}
   const [code,data,cookie]=route(req.method,req.url,req.headers,JSON.parse(input||'{}'));
   if(data.payload){data.image=await qr.toDataURL(data.payload,{width:360});delete data.payload}
   if(cookie)res.setHeader('Set-Cookie',cookie);
   res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify(data));
  }catch{res.writeHead(400);res.end()}
 }).listen(process.env.PORT||8080);
}
