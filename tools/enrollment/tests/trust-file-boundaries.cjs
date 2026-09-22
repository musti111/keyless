'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {createRecoveryStore}=require('../shared/recovery-store.cjs');
const phone=n=>{const bytes=Buffer.alloc(32);bytes.writeUInt32BE(n);return {credentialId:'phone-'+n,publicKey:bytes.toString('base64')};};
function fixture(document){const directory=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-trust-boundaries-')),file=path.join(directory,'trusted-phone-keys.json');fs.writeFileSync(file,JSON.stringify(document));return {directory,file,store:createRecoveryStore(directory)};}
const records=Array.from({length:3100},(_,i)=>({...phone(i+1),credentialId:String(i+1).padEnd(240,'x')}));
const doc={version:1,credentials:records};
assert(Buffer.byteLength(JSON.stringify(doc))<1048576);
assert(Buffer.byteLength(JSON.stringify({...doc,recovery:[]},null,2))>1048576);
let f=fixture(doc),before=fs.readFileSync(f.file),revision=f.store.snapshot().revision;
assert.throws(()=>f.store.append(phone(9999),revision),/size limit/);
assert.deepEqual(fs.readFileSync(f.file),before);assert.equal(f.store.snapshot().revision,revision);
assert.deepEqual(fs.readdirSync(f.directory),['trusted-phone-keys.json']);
for(const revoked of [[phone(1),phone(1)],[{...phone(1),extra:'unsupported'}],[{...phone(1),publicKey:phone(2).publicKey}],[null]]){
  f=fixture({version:1,credentials:[phone(1),phone(2)],revoked});before=fs.readFileSync(f.file);
  assert.throws(()=>f.store.snapshot());assert.throws(()=>f.store.append(phone(3),'0'.repeat(64)));assert.deepEqual(fs.readFileSync(f.file),before);
}
f=fixture({version:1,credentials:[phone(1)],revoked:[phone(1),phone(2)]});assert.equal(f.store.snapshot().revoked.length,2);
console.log('PASS: oversized replacement is refused before commit; original trust stays readable; malformed, duplicate and conflicting revocations fail closed; current and historical revocations remain valid.');
