'use strict';
const assert=require('node:assert/strict'),{PassThrough}=require('node:stream'),{sign,createHash}=require('node:crypto');
const {fixture}=require('./additional-phone-proof.cjs');
const {AdditionalPhoneGate}=require('../shared/additional-phone-gate.cjs');
const {createLocalEnrollmentPrompt}=require('../shared/local-enrollment-prompt.cjs');
(async()=>{
 for(const approved of [true,false]){
  const f=fixture(),input=new PassThrough(),output=new PassThrough();input.isTTY=output.isTTY=true;let shown='';output.on('data',chunk=>shown+=chunk);
  const gate=new AdditionalPhoneGate({...f.options.authority,registeredBrowserPublicKey:f.options.registeredBrowserPublicKey,snapshot:f.store.snapshot,now:()=>1000000,
   confirmCandidate:createLocalEnrollmentPrompt({input,output,operation:'add-phone',now:()=>1000000}),
   signDesktop:bytes=>sign(null,bytes,f.desktop.privateKey).toString('base64')});
  const setup=gate.startLocally(f.session.context,f.candidate);
  const waiting=gate.submit({...f.proof,code:setup.code});
  assert(shown.includes('ADD an additional trusted phone'));assert(shown.includes(f.prior.credentialId));assert(shown.includes(f.candidate.credentialId));
  const suffix=createHash('sha256').update(Buffer.from(f.candidate.publicKey,'base64')).digest('hex').slice(-8);
  input.write(approved?'add '+suffix+'\n':'cancel\n');
  if(approved){const desktop=await waiting;assert.equal(f.verifier.redeem({...f.proof,...desktop}).status,'added');assert.deepEqual(f.store.snapshot().credentials,[f.prior,f.candidate]);}
  else{await assert.rejects(waiting);assert.deepEqual(f.store.snapshot().credentials,[f.prior]);}
 }
 console.log('PASS: phone/browser proofs → actual local add-phone prompt → desktop signature → independent verifier → revision-checked append; cancellation writes nothing.');
 console.log('Scope: generated identities, simulated terminal input and temporary trust files. No live or mobile integration.');
})().catch(error=>{console.error(error);process.exitCode=1;});
