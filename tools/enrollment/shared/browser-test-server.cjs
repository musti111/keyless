'use strict';
const http=require('node:http'),fs=require('node:fs'),path=require('node:path');
const BASE='/keyless-enrollment-test',COOKIE='keyless_enrollment_test';
const page='<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Keyless browser enrollment test</title><link rel="stylesheet" href="'+BASE+'/style.css"></head><body><main><h1>Phone setup test</h1><p>This test uses your saved browser key and writes only to a disposable trust file. It does not sign you into Web Demo.</p><img id="qr" alt="Phone setup QR"><p id="status" role="status">Checking saved browser key…</p><label>Phone response JSON<textarea id="response" maxlength="4096" spellcheck="false"></textarea></label><label>Local setup code<input id="code" inputmode="numeric" maxlength="8" autocomplete="off"></label><button id="approve" disabled>Verify with this browser</button></main><script src="'+BASE+'/client.js"></script></body></html>';
const css='body{font:17px system-ui;background:#f7f7fa;color:#111;margin:0;padding:24px}main{max-width:760px;margin:auto}p{line-height:1.5}img{display:block;width:100%;max-width:620px;margin:auto}textarea,input,button{box-sizing:border-box;width:100%;padding:16px;margin:12px 0 24px;border:1px solid #ccc;border-radius:14px;font:inherit}textarea{min-height:140px}button{background:#111;color:white}button:disabled{opacity:.5}label{display:block}';
function createBrowserTestServer(session,svg,{live=false}={}){
 const route=live?'/keyless-enrollment':BASE;
 const cookieName=live?'keyless_enrollment_live':COOKIE;
 const renderedPage=live?page.replaceAll(BASE,route).replaceAll('Phone setup test','Set up your first phone').replace('Keyless browser enrollment test','Keyless phone enrollment').replace('This test uses your saved browser key and writes only to a disposable trust file. It does not sign you into Web Demo.','This setup saves your first trusted phone for Web Demo after you approve it in the local terminal. Restart Web Demo afterward to sign in.'):page;
 let script=fs.readFileSync(path.join(__dirname,'../browser-client.js'),'utf8');
 if(live)script=script.replaceAll(BASE,route).replaceAll('Test session','Setup session').replaceAll('Test expired','Setup expired').replaceAll('fresh test','fresh setup').replaceAll('Enrollment test','Enrollment').replace('PASS: saved browser key, phone proof and local desktop approval verified. A disposable enrollment was saved. Your live account is unchanged.','Phone enrollment saved. Stop this setup terminal and restart Web Demo, then sign in with Keyless.');
 return http.createServer(async(req,res)=>{
  const send=(code,data,type='application/json')=>{if(!res.destroyed){res.writeHead(code,{'Content-Type':type});res.end(typeof data==='string'||Buffer.isBuffer(data)?data:JSON.stringify(data));}};
  res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  res.setHeader('Referrer-Policy','no-referrer');
  if(req.headers.host!=='localhost:4000'||(req.headers.origin&&req.headers.origin!=='http://localhost:4000'))return send(403,{error:'Wrong origin or host'});
  if(req.method==='GET'){
   if(req.url===route){res.setHeader('Set-Cookie',cookieName+'='+session.cookie+'; HttpOnly; SameSite=Strict; Max-Age=300; Path='+route);return send(200,renderedPage,'text/html; charset=utf-8');}
   if(req.url===route+'/context')return send(200,session.publicContext);
   if(req.url===route+'/request.svg')return send(200,svg,'image/svg+xml');
   if(req.url===route+'/client.js')return send(200,script,'application/javascript');
   if(req.url===route+'/style.css')return send(200,css,'text/css');
  }
  if(req.method==='POST'&&req.url===route+'/respond'){
   if(req.headers.origin!=='http://localhost:4000'||!/^application\/json(?:;|$)/i.test(req.headers['content-type']||''))return send(403,{error:'Original browser required'});
   const cookies=(req.headers.cookie||'').split(';').map(item=>item.trim()).filter(item=>item.startsWith(cookieName+'='));
   if(cookies.length!==1||cookies[0]!==cookieName+'='+session.cookie)return send(403,{error:'Original browser required'});
   try{
    let body='';for await(const chunk of req){body+=chunk.toString('utf8');if(Buffer.byteLength(body)>8192){send(413,{error:'Request too large'});return;}}
    const result=await session.submit(JSON.parse(body),session.cookie,req.headers.origin);return send(200,result);
   }catch{return send(400,{error:'Test proof refused, cancelled or expired'});}
  }
  return send(404,{error:'Not found'});
 });
}
module.exports={createBrowserTestServer};
