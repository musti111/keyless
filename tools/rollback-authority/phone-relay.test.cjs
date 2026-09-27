'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),c=require('node:crypto');
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),{createRequire}=require('node:module');
const local=createRequire(path.join(process.env.KEYLESS_TEST_REPO||require('./repo-path.cjs'),'mobile/package.json'));
const {servePhoneRelay}=require('./phone-relay.cjs');
const exportsObject={};
vm.runInNewContext(local('typescript').transpileModule(fs.readFileSync(path.join(__dirname,'mobile/fixture-phone-transport.ts'),'utf8'),{compilerOptions:{target:99,module:1}}).outputText,
  {exports:exportsObject,URL,TextEncoder,AbortController,setTimeout,clearTimeout,fetch});
const response={transactionId:'fixture-transaction',signature:'fixture-response'},challenge=()=>c.randomBytes(32).toString('hex');
test('actual mobile HTTP transport joins duplicate submissions and binds receipt challenge',async()=>{
  let calls=0; const relay=await servePhoneRelay({transactionId:response.transactionId,expiresAt:Date.now()+60000,
    approve:async value=>{calls++;assert.deepEqual(value,response);},receipt:async value=>({challenge:value})});
  try {
    const exchange=exportsObject.fixturePhoneTransport(relay),a=challenge(),b=challenge();
    const results=await Promise.all([exchange(response,a),exchange(response,b)]);
    assert.equal(calls,1);assert.equal(results[0].challenge,a);assert.equal(results[1].challenge,b);
    await assert.rejects(exchange({...response,signature:'changed'},challenge()));assert.equal(calls,1);
  }finally{await relay.close();}
});
test('relay rejects wrong token, transaction, browser origin and malformed challenge before approval',async()=>{
  let calls=0;const relay=await servePhoneRelay({transactionId:response.transactionId,expiresAt:Date.now()+60000,approve:async()=>{calls++;},receipt:async()=>({})});
  try {
    const exchange=exportsObject.fixturePhoneTransport(relay);
    await assert.rejects(exchange({...response,transactionId:'different'},challenge()));
    await assert.rejects(exportsObject.fixturePhoneTransport({...relay,token:'0'.repeat(64)})(response,challenge()));
    await assert.rejects(exchange(response,'invalid'));
    const reply=await fetch(relay.url,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+relay.token,Origin:'http://localhost:4000'},body:JSON.stringify({response,challenge:challenge()})});
    assert.equal(reply.status,400);assert.equal(calls,0);
  }finally{await relay.close();}
});
test('relay failure is not retried as another mutation and does not produce receipt',async()=>{
  let calls=0,receipts=0;const relay=await servePhoneRelay({transactionId:response.transactionId,expiresAt:Date.now()+60000,approve:async()=>{calls++;throw Error('Refused');},receipt:async()=>{receipts++;return{};}});
  try{const exchange=exportsObject.fixturePhoneTransport(relay);await assert.rejects(exchange(response,challenge()));await assert.rejects(exchange(response,challenge()));assert.equal(calls,1);assert.equal(receipts,0);}finally{await relay.close();}
});
test('mobile fixture refuses remote or credential-bearing endpoint configuration',()=>{
  for(const url of ['https://example.com/phone-response','http://localhost:4000/phone-response','http://user@127.0.0.1:4000/phone-response','http://127.0.0.1:4000/phone-response?token=x'])assert.throws(()=>exportsObject.fixturePhoneTransport({url,token:'a'.repeat(64)}));
});
