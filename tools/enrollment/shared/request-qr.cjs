'use strict';
const fs=require('node:fs'),path=require('node:path');
async function writeRequestQr(request,directory,qrcode){
 if(!request||request.type!=='keyless-enrollment-request-v1'||!Number.isSafeInteger(request.context?.expiresAt))throw Error('Invalid enrollment QR request');
 const encoded=JSON.stringify(request);
 if(Buffer.byteLength(encoded,'utf8')>4096)throw Error('Setup request too large for QR');
 const svg=await qrcode.toString(encoded,{type:'svg',errorCorrectionLevel:'M',margin:4,width:760});
 const filename=path.join(directory,'phone-setup-qr.html');
 const expiry=new Date(request.context.expiresAt).toISOString();
 const html='<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+
 '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'+
 '<title>Keyless enrollment test QR</title><style>body{font-family:system-ui;background:#f7f7fa;margin:0;padding:24px;text-align:center;color:#111}main{max-width:820px;margin:auto}svg{display:block;width:100%;height:auto;background:white}p{line-height:1.5}</style></head><body><main>'+
 '<h1>Scan phone setup</h1><p>In Keyless on your phone, open M → Review phone setup → Scan setup QR.</p>'+svg+
 '<p>Isolated enrollment test. This QR contains a signed request, not a private key or setup code.</p><p>Expiry (UTC): '+expiry+
 '. Once expired, close this page and start a new test in the terminal.</p><p>Keep the Windows test terminal open.</p></main></body></html>';
 fs.writeFileSync(filename,html,{flag:'wx'});
 return filename;
}
module.exports={writeRequestQr};
