'use strict';
// One disposable transaction, loopback only. Not a LAN or production server.
const http = require('node:http'), c = require('node:crypto');
const p = require('./protocol.cjs');
async function servePhoneRelay({ transactionId, expiresAt, approve, receipt }) {
  p.id(transactionId);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now() || expiresAt > Date.now() + 300000) throw Error('Invalid expiry');
  const token = c.randomBytes(32).toString('hex');
  let acceptedHash, work;
  const server = http.createServer(async (req, res) => {
    res.setHeader('Cache-Control','no-store'); res.setHeader('Content-Type','application/json');
    res.setHeader('X-Content-Type-Options','nosniff');
    const reject = () => { if (!res.destroyed) { res.writeHead(400); res.end('{}'); } };
    if (req.method !== 'POST' || req.url !== '/phone-response' || req.headers.host !== '127.0.0.1:' + server.address().port || req.headers.origin ||
        req.headers['content-type'] !== 'application/json' || req.headers.authorization !== 'Bearer ' + token || Date.now() >= expiresAt) return reject();
    try {
      const chunks=[]; let length=0;
      for await (const chunk of req) { length+=chunk.length; if(length>16384) throw Error('Too large'); chunks.push(chunk); }
      const input=JSON.parse(Buffer.concat(chunks).toString('utf8'));
      p.exact(input,'response,challenge'); p.revision(input.challenge);
      if (!input.response || input.response.transactionId !== transactionId || Date.now() >= expiresAt) throw Error('Wrong transaction');
      const hash=p.hash(JSON.stringify(input.response));
      // Concurrent identical delivery joins one operation; changing the proof cannot retry it.
      if (work && hash !== acceptedHash) throw Error('Different response');
      if (!work) { acceptedHash=hash; work=Promise.resolve().then(()=>approve(input.response)); }
      await work;
      if(Date.now()>=expiresAt) throw Error('Expired');
      const result=await receipt(input.challenge);
      res.end(JSON.stringify(result));
    } catch { reject(); }
  });
  server.requestTimeout=5000; server.headersTimeout=5000;
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  return { url:'http://127.0.0.1:'+server.address().port+'/phone-response', token,
    close:async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));} };
}
module.exports={servePhoneRelay};
