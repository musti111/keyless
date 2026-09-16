'use strict';
const assert=require('node:assert/strict');
const {PassThrough}=require('node:stream');
const {createLocalEnrollmentPrompt}=require('../shared/local-enrollment-prompt.cjs');
const candidate={origin:'http://localhost:4000',appId:'web-demo',desktopDeviceId:'computer-fixture',
 credentialId:'phone-fixture',phoneFingerprintSha256:'a'.repeat(64),expiresAt:Date.now()+30000};
function fixture(tty=true,operation='first-phone'){
 const input=new PassThrough(),output=new PassThrough();input.isTTY=output.isTTY=tty;
 let shown='';output.on('data',chunk=>shown+=chunk.toString());
 return {input,output,shown:()=>shown,confirm:createLocalEnrollmentPrompt({input,output,operation})};
}
(async()=>{
 let f=fixture(),pending=f.confirm(candidate);assert(f.shown().includes('aaaaaaaa aaaaaaaa'));
 f.input.write('approve aaaaaaaa\n');assert.equal(await pending,true);
 for(const answer of ['yes','approve bbbbbbbb','']) {
   f=fixture();pending=f.confirm(candidate);f.input.write(answer+'\n');assert.equal(await pending,false);
 }
 f=fixture(false);assert.equal(await f.confirm(candidate),false);assert.equal(f.shown(),'');
 console.log('PASS: exact candidate acknowledgement required; generic yes, wrong fingerprint suffix and noninteractive input refused.');
 f=fixture();let controller=new AbortController();pending=f.confirm(candidate,controller.signal);
 assert.equal(await f.confirm(candidate),false);controller.abort();assert.equal(await pending,false);
 f.input.write('approve aaaaaaaa\n');
 f=fixture();pending=f.confirm(candidate);f.input.end();assert.equal(await pending,false);
 f=fixture();assert.equal(await f.confirm({...candidate,expiresAt:Date.now()-1}),false);
 f=fixture();assert.equal(await f.confirm({...candidate,expiresAt:Date.now()+20}),false);
 console.log('PASS: overlapping prompt, cancellation, closed terminal and expired prompt cannot approve.');
 f=fixture();pending=f.confirm({...candidate,credentialId:'phone\u001b[2J\nAPPROVED\u202e'});
 assert(!f.shown().includes('\u001b'));assert(!f.shown().includes('\u202e'));
 assert(f.shown().includes('\\u001b'));assert(f.shown().includes('\\u202e'));
 f.input.write('cancel\n');assert.equal(await pending,false);
 console.log('PASS: candidate text cannot inject terminal escape sequences or bidirectional display controls.');
 const addition={...candidate,operation:'add-phone',authorizingCredentialId:'existing-phone',trustRevision:'b'.repeat(64)};
 f=fixture(true,'add-phone');pending=f.confirm(addition);assert(f.shown().includes('ADD an additional trusted phone'));assert(f.shown().includes('existing-phone'));assert(!f.shown().includes('first enrollment'));f.input.write('approve aaaaaaaa\n');assert.equal(await pending,false);
 f=fixture(true,'add-phone');pending=f.confirm(addition);f.input.write('add aaaaaaaa\n');assert.equal(await pending,true);
 f=fixture(true,'add-phone');assert.equal(await f.confirm(candidate),false);
 console.log('PASS: additional-phone prompt identifies the authorizing phone and requires add acknowledgement; first-phone metadata and acknowledgement refused.');
 console.log('Scope: actual prompt logic using simulated terminal streams; no live enrollment enabled.');
})().catch(error=>{console.error(error);process.exitCode=1;});
