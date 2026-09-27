'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),c=require('node:crypto');
const {reviewServiceConfig}=require('./service-config.cjs');
const keys=c.generateKeyPairSync('ed25519');
const config={type:'keyless-authority-config-candidate-v1',audience:'fixture:authority',scope:'fixture:account',endpoint:'https://authority.example.test/rpc',publicKey:keys.publicKey.export({type:'spki',format:'pem'})};
test('public service configuration fingerprints include endpoint and account scope',()=>{
 const a=reviewServiceConfig(config);
 for(const change of [{scope:'fixture:other'},{audience:'fixture:other'},{endpoint:'https://other.example.test/rpc'}]){
  const b=reviewServiceConfig({...config,...change});assert.equal(b.publicKeyFingerprint,a.publicKeyFingerprint);assert.notEqual(b.configurationFingerprint,a.configurationFingerprint);
 }
 assert.equal(Buffer.from(a.mobilePublicKey,'base64').length,32);assert(Object.isFrozen(a.config));
});
test('configuration refuses secrets, extra fields, insecure URLs and alternate paths',()=>{
 for(const endpoint of ['http://authority.example.test/rpc','https://u:p@authority.example.test/rpc','https://authority.example.test/rpc?token=x','https://authority.example.test/other','https://127.0.0.1/rpc','https://host.local/rpc','https://authority.example.test/rpc#x'])assert.throws(()=>reviewServiceConfig({...config,endpoint}));
 assert.throws(()=>reviewServiceConfig({...config,token:'secret'}));
 assert.throws(()=>reviewServiceConfig({...config,publicKey:keys.privateKey.export({type:'pkcs8',format:'pem'})}));
 assert.throws(()=>reviewServiceConfig({...config,scope:'live:account'}));
});
test('configuration fingerprint is independent of input property order and detects key replacement',()=>{
 const a=reviewServiceConfig(config),reordered=Object.fromEntries(Object.entries(config).reverse());
 assert.equal(a.configurationFingerprint,reviewServiceConfig(reordered).configurationFingerprint);
 const b=reviewServiceConfig({...config,publicKey:c.generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'})});
 assert.notEqual(a.publicKeyFingerprint,b.publicKeyFingerprint);assert.notEqual(a.configurationFingerprint,b.configurationFingerprint);
});
