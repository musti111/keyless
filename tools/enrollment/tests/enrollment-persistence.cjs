'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { fork } = require('node:child_process');
const { PassThrough } = require('node:stream');
const { generateKeyPairSync, createHash, sign } = require('node:crypto');
const { createFirstPhoneStore } = require('../shared/first-phone-store.cjs');
const { EnrollmentVerifier, signedBytes } = require('../shared/enrollment-proof.cjs');
const { DesktopEnrollmentGate } = require('../shared/desktop-enrollment-gate.cjs');
const { createLocalEnrollmentPrompt } = require('../shared/local-enrollment-prompt.cjs');

if (process.argv[2] === '--writer') {
  const store = createFirstPhoneStore(process.argv[3]);
  process.send('ready');
  process.once('message', () => {
    try {
      store.persist({credentialId:process.argv[4], publicKey:Buffer.alloc(32, 1).toString('base64')});
      process.exit(0);
    } catch { process.exit(2); }
  });
} else main().catch(error => { console.error(error); process.exitCode = 1; });

async function main() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-enrollment-test-'));
  const directory = name => { const value=path.join(root,name); fs.mkdirSync(value); return value; };
  try {
    const desktop=generateKeyPairSync('ed25519'), phone=generateKeyPairSync('ed25519');
    const browser=generateKeyPairSync('ec',{namedCurve:'P-256'});
    const jwk=browser.publicKey.export({format:'jwk'});
    const authority={version:1,purpose:'keyless-local-first-phone-enrollment-v1',appId:'web-demo',
      origin:'http://localhost:4000',desktopDeviceId:'fixture-desktop',
      publicKey:desktop.publicKey.export({format:'pem',type:'spki'}),
      publicKeyFingerprintSha256Spki:createHash('sha256').update(desktop.publicKey.export({format:'der',type:'spki'})).digest('hex')};
    const candidate={credentialId:'fixture-phone',publicKey:Buffer.from(phone.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')};
    const dir=directory('complete'), store=createFirstPhoneStore(dir);
    const verifier=new EnrollmentVerifier({authority,...store});
    const session=verifier.open(jwk);
    const input=new PassThrough(),output=new PassThrough();
    input.isTTY=output.isTTY=true;
    let shown='';output.on('data',chunk=>shown+=chunk.toString());
    const confirmCandidate=createLocalEnrollmentPrompt({input,output});
    const gate=new DesktopEnrollmentGate({...authority,registeredBrowserPublicKey:jwk,
      confirmCandidate,
      signDesktop:bytes=>sign(null,bytes,desktop.privateKey).toString('base64')});
    const {code}=gate.startLocally(session.context);
    const phoneSignature=sign(null,signedBytes('phone',session.context,candidate),phone.privateKey).toString('base64');
    const browserSignature=sign('sha256',signedBytes('browser',session.context,candidate),
      {key:browser.privateKey,dsaEncoding:'ieee-p1363'}).toString('base64');
    const approval=gate.submit({code,candidate,phoneSignature,browserSignature,origin:authority.origin});
    const fingerprint=createHash('sha256').update(Buffer.from(candidate.publicKey,'base64')).digest('hex');
    assert(shown.includes(fingerprint.match(/.{8}/g).join(' ')));
    assert.equal(gate.status().state,'awaiting-local-approval');
    assert.equal(store.hasIdentity(),false);
    input.write('approve '+fingerprint.slice(-8)+'\n');
    const desktopProof=await approval;
    assert.equal(store.hasIdentity(),false);
    const request={transactionId:session.context.transactionId,cookie:session.cookie,origin:authority.origin,
      candidate,phoneSignature,browserSignature,...desktopProof};
    await assert.rejects(verifier.redeem({...request,cookie:'wrong'}));
    assert.equal(store.hasIdentity(),false);
    assert.equal((await verifier.redeem(request)).status,'enrolled');
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir,'trusted-phone-keys.json'),'utf8')),
      {version:1,credentials:[candidate]});
    await assert.rejects(verifier.redeem(request));
    const restarted=new EnrollmentVerifier({authority,...createFirstPhoneStore(dir)});
    assert.throws(()=>restarted.open(jwk));
    console.log('PASS: phone/browser proofs → local desktop approval → independent website verification → actual trust file; replay and restart cannot replace it.');

    for(const content of ['broken JSON',JSON.stringify({version:1,credentials:[]}),JSON.stringify({version:1,credentials:[candidate]})]) {
      const testDir=directory('existing-'+Math.random().toString(36).slice(2));
      const target=path.join(testDir,'trusted-phone-keys.json'); fs.writeFileSync(target,content);
      const existing=createFirstPhoneStore(testDir);
      assert.equal(existing.hasIdentity(),true);assert.throws(()=>existing.persist(candidate));
      assert.equal(fs.readFileSync(target,'utf8'),content);
    }
    const projectedDir=directory('projection');
    createFirstPhoneStore(projectedDir).persist({...candidate,privateKey:'SENTINEL-SECRET',setupCode:'SENTINEL-CODE'});
    assert(!fs.readFileSync(path.join(projectedDir,'trusted-phone-keys.json'),'utf8').includes('SENTINEL'));
    const failDir=directory('failure'), failing=createFirstPhoneStore(failDir); fs.rmdirSync(failDir);
    assert.throws(()=>failing.persist(candidate));
    console.log('PASS: malformed/empty/existing trust files preserved; extra fields excluded; missing directory fails without enrollment.');

    const raceDir=directory('race');
    const children=Array.from({length:6},(_,i)=>fork(__filename,['--writer',raceDir,'phone-'+i],{stdio:['ignore','ignore','inherit','ipc']}));
    const exits=children.map(child=>new Promise((resolve,reject)=>{child.once('exit',resolve);child.once('error',reject);}));
    await Promise.all(children.map(child=>new Promise(resolve=>child.once('message',resolve))));
    children.forEach(child=>child.send('go'));
    const codes=await Promise.all(exits);
    assert.equal(codes.filter(code=>code===0).length,1);
    assert.equal(codes.filter(code=>code===2).length,5);
    assert.equal(JSON.parse(fs.readFileSync(path.join(raceDir,'trusted-phone-keys.json'),'utf8')).credentials.length,1);
    assert.deepEqual(fs.readdirSync(raceDir),['trusted-phone-keys.json']);
    console.log('PASS: six independent writers produce exactly one complete pin file; five refuse; no temporary files remain.');
    console.log('Scope: generated fixture keys, actual approval prompt with simulated terminal streams, disposable files. No live phone, HTTP routes, or database touched.');
  } finally {
    // Fixed mkdtemp-owned test directory, never a user/project path.
    fs.rmSync(root,{recursive:true,force:true});
  }
}
