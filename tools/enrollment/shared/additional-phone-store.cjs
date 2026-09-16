'use strict';
const fs=require('node:fs'),path=require('node:path');
const {createHash,randomUUID}=require('node:crypto');

// Persistence primitive only: NOT an authorization API. A separate add-phone
// verifier must bind approvals to snapshot.revision before calling append.
// All writers of this trust file must cooperate with this lock. No lock recovery,
// replacement, removal, HTTP entry point or first-phone fallback is provided.
function createAdditionalPhoneStore(directory) {
 if(!path.isAbsolute(directory))throw Error('Absolute trust directory required');
 const filename=path.join(directory,'trusted-phone-keys.json');
 const lock=path.join(directory,'.phone-trust-update.lock');
 const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
 function checkDirectory(){const stat=fs.lstatSync(directory);if(!stat.isDirectory()||stat.isSymbolicLink())throw Error('Protected local directory required');}
 function validate(entry){
  if(!entry||typeof entry.credentialId!=='string'||!entry.credentialId.trim()||entry.credentialId.length>256||typeof entry.publicKey!=='string')throw Error('Invalid phone identity');
  const bytes=Buffer.from(entry.publicKey,'base64');
  if(bytes.length!==32||bytes.toString('base64')!==entry.publicKey)throw Error('Invalid public phone key');
  return {credentialId:entry.credentialId,publicKey:entry.publicKey};
 }
 function read(){
  checkDirectory();const stat=fs.lstatSync(filename);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>1024*1024)throw Error('Regular trust file required');
  const bytes=fs.readFileSync(filename),document=JSON.parse(bytes.toString('utf8'));
  if(!document||Object.keys(document).sort().join(',')!=='credentials,version'||document.version!==1||!Array.isArray(document.credentials)||!document.credentials.length)throw Error('Existing version-1 phone trust required');
  const ids=new Set(),keys=new Set();
  for(const entry of document.credentials){
   if(!entry||Object.keys(entry).sort().join(',')!=='credentialId,publicKey')throw Error('Unsupported trust entry');
   validate(entry);
   if(ids.has(entry.credentialId)||keys.has(entry.publicKey))throw Error('Duplicate trusted identity');
   ids.add(entry.credentialId);keys.add(entry.publicKey);
  }
  return {bytes,document,revision:hash(bytes)};
 }
 function snapshot(){const current=read();return Object.freeze({revision:current.revision,credentials:Object.freeze(current.document.credentials.map(entry=>Object.freeze({...entry})))});}
 function append(candidate,expectedRevision){
  const clean=validate(candidate);
  if(typeof expectedRevision!=='string'||!/^[a-f0-9]{64}$/.test(expectedRevision))throw Error('Approved trust revision required');
  checkDirectory();
  // Never remove a lock owned by another or crashed process.
  const lockFd=fs.openSync(lock,'wx',0o600);
  let temporary,temporaryFd;
  try{
   const current=read();
   if(current.revision!==expectedRevision)throw Error('Trust changed; start a fresh approval');
   if(current.document.credentials.some(entry=>entry.credentialId===clean.credentialId||entry.publicKey===clean.publicKey))throw Error('Phone already trusted or conflicts with an existing identity');
   const content=JSON.stringify({version:1,credentials:[...current.document.credentials,clean]},null,2)+'\n';
   temporary=path.join(directory,'.phone-trust-'+randomUUID()+'.tmp');
   temporaryFd=fs.openSync(temporary,'wx',0o600);fs.writeFileSync(temporaryFd,content);fs.fsyncSync(temporaryFd);fs.closeSync(temporaryFd);temporaryFd=undefined;
   if(read().revision!==expectedRevision)throw Error('Trust changed during approval');
   // Complete-file replacement, while the cooperating-writer lock is held.
   fs.renameSync(temporary,filename);temporary=undefined;
   return {status:'added',credentialId:clean.credentialId,revision:hash(Buffer.from(content))};
  }finally{
   if(temporaryFd!==undefined)fs.closeSync(temporaryFd);
   if(temporary)try{fs.unlinkSync(temporary);}catch{}
   fs.closeSync(lockFd);
   // Cleanup failure after a committed rename must not imply the pin was unsaved.
   try{fs.unlinkSync(lock);}catch{}
  }
 }
 return {snapshot,append};
}
module.exports={createAdditionalPhoneStore};
