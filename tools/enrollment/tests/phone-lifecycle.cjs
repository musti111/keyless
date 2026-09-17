'use strict';
const assert=require('node:assert/strict'),c=require('node:crypto');
const {fixture}=require('./recovery-replacement.cjs');
const {createRevocationSession,bytes}=require('../shared/revocation-session.cjs');
const {createAdditionalPhoneStore}=require('../shared/additional-phone-store.cjs');
const {createRecoveryReplacementSession,signedBytes}=require('../shared/recovery-replacement-session.cjs');
function revoke(f,approveLocally=async()=>({code:f.oldCode,confirmed:true})){
  const session=createRevocationSession({...f.options,approveLocally}),context=session.publicContext.context;
  const body={clientId:f.options.registeredBrowser.clientId,browserSignature:c.sign('sha256',bytes('browser',context),{key:f.browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64')};
  return {session,body,submit:(b=body)=>session.submit(b,session.cookie,context.origin)};
}
(async()=>{
  let f=await fixture(),r=revoke(f);assert.equal((await r.submit()).status,'phone-revoked');await assert.rejects(r.submit());
  assert.equal(createAdditionalPhoneStore(require('node:path').dirname(f.filename)).snapshot().credentials.length,0);
  // Last phone is blocked, but its saved code can still authorize a new phone.
  const session=createRecoveryReplacementSession(f.options),context=session.publicContext.context;
  const body={clientId:f.options.registeredBrowser.clientId,phoneSignature:c.sign(null,signedBytes('phone',context),f.replacementPhone.privateKey).toString('base64'),
    browserSignature:c.sign('sha256',signedBytes('browser',context),{key:f.browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64')};
  assert.equal((await session.submit(body,session.cookie,context.origin)).status,'phone-recovered');
  assert.throws(()=>f.store.append({credentialId:'renamed-old',publicKey:f.options.store.snapshot().revoked[0].publicKey},f.store.snapshot().revision));
  assert.throws(()=>f.store.enable({...f.store.snapshot().recovery[0],credentialId:'fixture-phone'},f.store.snapshot().revision));
  for(const confirm of [async()=>({code:'wrong',confirmed:true}),async()=>({code:'',confirmed:false})]){
    f=await fixture();r=revoke(f,confirm);const before=f.store.snapshot().revision;await assert.rejects(r.submit());assert.equal(f.store.snapshot().revision,before);
  }
  f=await fixture();r=revoke(f);await assert.rejects(r.submit({...r.body,browserSignature:f.body.browserSignature}));assert.equal(f.store.snapshot().revoked.length,0);
  f=await fixture();r=revoke(f);f.advance(300000);await assert.rejects(r.submit());
  f=await fixture();r=revoke(f);r.session.cancel();await assert.rejects(r.submit());
  f=await fixture();let release;r=revoke(f,()=>new Promise(resolve=>{release=resolve;}));const pending=r.submit();await assert.rejects(r.submit());r.session.cancel();release({code:f.oldCode,confirmed:true});await assert.rejects(pending);
  f=await fixture();r=revoke(f);f.store.append({credentialId:'other',publicKey:Buffer.alloc(32,9).toString('base64')},f.store.snapshot().revision);await assert.rejects(r.submit());
  console.log('PASS: enable → revoke last phone → recover succeeds; revoked keys cannot be re-added; code survives revocation and is consumed by recovery; wrong domain/code, expiry, cancellation, races and stale trust fail closed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
