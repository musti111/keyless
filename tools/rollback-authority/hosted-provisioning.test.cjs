'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {prepareHostedTest}=require('./prepare-hosted-test.cjs');
test('host preparation separates simulator secrets from service inputs and never overwrites',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-host-')),out=path.join(root,'new');
 try{
  const result=prepareHostedTest(out,'fixture.onrender.com');assert.equal(result.status,'prepared-not-uploaded');
  assert.deepEqual(fs.readdirSync(path.join(out,'service-data')).sort(),['access-token.txt','authority.sqlite','public-config.json','service-key.pem']);
  assert.deepEqual(fs.readdirSync(path.join(out,'client-private')).sort(),['access-token.txt','public-config.json','test-client-private.json']);
  const original=fs.readFileSync(path.join(out,'service-data','authority.sqlite'));
  assert.throws(()=>prepareHostedTest(out,'fixture.onrender.com'),/New absolute/);
  assert.deepEqual(fs.readFileSync(path.join(out,'service-data','authority.sqlite')),original);
  assert(fs.existsSync(path.join(out,'READY.json')));
  assert(!JSON.stringify(result).includes('PRIVATE KEY'));
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
test('host preparation refuses invalid destination and endpoint before creating files',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-host-')),out=path.join(root,'new');
 try{assert.throws(()=>prepareHostedTest('relative','fixture.onrender.com'));assert.throws(()=>prepareHostedTest(out,'https://fixture.onrender.com/rpc'));assert(!fs.existsSync(out));}finally{fs.rmSync(root,{recursive:true,force:true});}
});
