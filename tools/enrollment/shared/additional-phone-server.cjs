'use strict';
const http=require('node:http'),fs=require('node:fs'),path=require('node:path');
const BASE='/keyless-add-phone',COOKIE='keyless_add_phone';
const page='<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Keyless additional phone setup</title><link rel="stylesheet" href="'+BASE+'/style.css"></head><body><main><h1>Add another phone</h1><p>Both phones and this computer must approve the addition. Existing phones remain trusted.</p><p id="candidate"></p><h2>1. New phone</h2><img id="qr" alt="New phone approval QR"><h2>2. Trusted phone</h2><img id="existing-qr" alt="Trusted phone authorization QR"><p id="status" role="status">Checking saved browser key…</p><label>New phone response JSON<textarea id="response" maxlength="4096" spellcheck="false"></textarea></label><label>Trusted phone response JSON<textarea id="existing-response" maxlength="4096" spellcheck="false"></textarea></label><label>Local setup code<input id="code" inputmode="numeric" maxlength="8" autocomplete="off"></label><button id="approve" disabled>Verify with this browser</button></main><script src="'+BASE+'/client.js"></script></body></html>';
const css='body{font:17px system-ui;background:#f7f7fa;color:#111;margin:0;padding:24px}main{max-width:760px;margin:auto}p{line-height:1.5}img{display:block;width:100%;max-width:620px;margin:auto}textarea,input,button{box-sizing:border-box;width:100%;padding:16px;margin:12px 0 24px;border:1px solid #ccc;border-radius:14px;font:inherit}textarea{min-height:140px}button{background:#111;color:white}button:disabled{opacity:.5}label{display:block}img[hidden]{display:none}';
function createAdditionalPhoneServer(session,svgs,{rehearsal=true,fixturePhone=false}={}){
 const route=BASE,cookieName=COOKIE;
 let renderedPage=rehearsal?page.replace('Both phones and this computer must approve the addition. Existing phones remain trusted.','Rehearsal only: approvals save a disposable copy. Your live trusted phones remain unchanged.'):page;
 if(fixturePhone){if(!rehearsal)throw Error('Simulated phone is rehearsal-only');renderedPage=renderedPage.replace('<h2>1. New phone</h2>','<h2>1. Simulated new phone (rehearsal only)</h2>').replace('<img id="qr" alt="New phone approval QR">','<img id="qr" hidden alt="Simulated phone"><p>The computer supplies the simulated phone approval. Scan only the trusted-phone QR below with your iPhone.</p>');}
 let script=fs.readFileSync(path.join(__dirname,'../additional-phone-browser.js'),'utf8');
 if(rehearsal)script=script.replace('Phone addition verified and saved in the setup trust store. Follow the local terminal instructions before signing in.','PASS: both phones, browser and desktop verified. A disposable addition was saved; your live trust is unchanged.');
 return http.createServer(async(req,res)=>{
  const send=(code,data,type='application/json')=>{if(!res.destroyed){res.writeHead(code,{'Content-Type':type});res.end(typeof data==='string'||Buffer.isBuffer(data)?data:JSON.stringify(data));}};
  res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  res.setHeader('Referrer-Policy','no-referrer');
  if(req.headers.host!=='localhost:4000'||(req.headers.origin&&req.headers.origin!=='http://localhost:4000'))return send(403,{error:'Wrong origin or host'});
  if(req.method==='GET'){
   if(req.url===route){res.setHeader('Set-Cookie',cookieName+'='+session.cookie+'; HttpOnly; SameSite=Strict; Max-Age=300; Path='+route);return send(200,renderedPage,'text/html; charset=utf-8');}
   if(req.url===route+'/context')return send(200,session.publicContext);
   if(req.url===route+'/new-phone.svg')return send(200,svgs.phone,'image/svg+xml');
   if(req.url===route+'/existing-phone.svg')return send(200,svgs.existingPhone,'image/svg+xml');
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
module.exports={createAdditionalPhoneServer};
