'use strict';
const { test } = require('node:test'), assert = require('node:assert/strict');
const c = require('node:crypto'), fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const p = require('./protocol.cjs'), possession = require('./recovery-possession.cjs'), { binding } = require('./lifecycle-verifier.cjs');
const { initializeFixture, openAuthority } = require('./authority.cjs'), { serve } = require('./server.cjs'), { createFixtureClient } = require('./client.cjs');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const { fixture } = require(path.join(repo, 'tools/enrollment/tests/recovery-setup.cjs'));
const setupModule = require(path.join(repo, 'tools/enrollment/shared/recovery-setup-session.cjs'));
const addModule = require(path.join(repo, 'tools/enrollment/shared/additional-phone-session.cjs'));
const addProof = require(path.join(repo, 'tools/enrollment/shared/additional-phone-proof.cjs'));
const pem = key => key.export({ type: 'spki', format: 'pem' });
const scope = 'fixture:lifecycle', audience = 'fixture:lifecycle-authority', clientId = 'fixture-client';
async function prepare(kind, transform) {
  const f = fixture();
  if (kind !== 'setup') await f.submit();
  const before = fs.readFileSync(f.filename, 'utf8');
  let bundle, next, signBundle;
  if (kind === 'setup' || kind === 'rotate') {
    let code;
    const session = setupModule.createRecoverySetupSession({ ...f.options, now: Date.now, confirmEnable: async data => { code = data.code; return true; } });
    const context = session.publicContext.context;
    const phoneSignature = c.sign(null, setupModule.signedBytes('phone', context), f.phone.privateKey).toString('base64');
    const browserSignature = c.sign('sha256', setupModule.signedBytes('browser', context), { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
    await session.submit({ clientId: f.options.registeredBrowser.clientId, code: session.setupCode,
      phoneResponse: { type: 'keyless-recovery-setup-response-v1', transactionId: context.transactionId, credentialId: context.recoveryRecord.credentialId, signature: phoneSignature }, browserSignature }, session.cookie, context.origin);
    bundle = { audience, scope, generation: 0, context, recoveryPublicKey: possession.publicKey(code, scope) };
    signBundle = (value, signingCode = code) => {
      value.desktopSignature = c.sign(null, Buffer.from(JSON.stringify({ type: 'keyless-recovery-setup-request-v1', context: value.context })), f.options.privateKey).toString('base64');
      value.phoneSignature = c.sign(null, setupModule.signedBytes('phone', value.context), f.phone.privateKey).toString('base64');
      value.browserSignature = c.sign('sha256', setupModule.signedBytes('browser', value.context), { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
      const bytes = binding('setup', value);
      value.recoverySignature = possession.sign(signingCode, scope, bytes);
      value.phoneBindingSignature = c.sign(null, bytes, f.phone.privateKey).toString('base64');
      value.desktopBindingSignature = c.sign(null, bytes, f.options.privateKey).toString('base64');
      value.browserBindingSignature = c.sign('sha256', bytes, { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
      return value;
    };
  } else {
    const phone = c.generateKeyPairSync('ed25519');
    const candidate = { credentialId: 'additional-fixture', publicKey: Buffer.from(phone.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
    const session = addModule.startAdditionalPhoneSession({ authority: { ...f.options.authority, purpose: 'keyless-local-add-phone-enrollment-v1' },
      privateKey: f.options.privateKey, registeredBrowser: f.options.registeredBrowser, store: f.store, authorizingCredentialId: 'fixture-phone', candidate, confirmCandidate: async () => true });
    const context = session.publicContext.context;
    bundle = { audience, scope, generation: 0, context, candidate };
    signBundle = value => {
      for (const [role, key, field] of [['phone',phone.privateKey,'phoneSignature'], ['existing-phone',f.phone.privateKey,'existingPhoneSignature'], ['desktop',f.options.privateKey,'desktopSignature']]) value[field] = c.sign(null, addProof.signedBytes(role, value.context, value.candidate), key).toString('base64');
      value.browserSignature = c.sign('sha256', addProof.signedBytes('browser', value.context, value.candidate), { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
      const bytes = binding('add-phone', value);
      for (const [key,field] of [[phone.privateKey,'phoneBindingSignature'],[f.phone.privateKey,'existingPhoneBindingSignature'],[f.options.privateKey,'desktopBindingSignature']]) value[field] = c.sign(null, bytes, key).toString('base64');
      value.browserBindingSignature = c.sign('sha256', bytes, { key: f.browser.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64');
      return value;
    };
    signBundle(bundle);
    const response = (role, signature) => ({ type: 'keyless-add-phone-response-v1', role, transactionId: context.transactionId, authorizingCredentialId: context.authorizingCredentialId, candidate, signature });
    await session.submit({ clientId: f.options.registeredBrowser.clientId, code: session.setup.code, phoneResponse: response('phone', bundle.phoneSignature), existingPhoneResponse: response('existing-phone', bundle.existingPhoneSignature), browserSignature: bundle.browserSignature }, session.cookie, context.origin);
  }
  next = fs.readFileSync(f.filename);
  let document = before;
  if (transform) { document = JSON.stringify(transform(JSON.parse(before), bundle)); bundle.context = { ...bundle.context, trustRevision: p.hash(document) }; }
  signBundle(bundle);
  const policy = { document, desktopPublicKey: f.options.authority.publicKey, browserPublicKeyJwk: f.options.registeredBrowser.publicKeyJwk,
    application: { appId: f.options.authority.appId, origin: f.options.authority.origin, desktopDeviceId: f.options.authority.desktopDeviceId },
    setupCredentialId: 'fixture-phone', recoveryId: JSON.parse(document).recovery?.[0]?.id || null,
    ...(kind !== 'setup' ? { recoveryPublicKey: possession.publicKey(f.localCode(), scope) } : {}) };
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-lifecycle-proof-')), filename = path.join(directory, 'authority.sqlite');
  const key = c.generateKeyPairSync('ed25519'), issuer = c.generateKeyPairSync('ed25519');
  initializeFixture(filename, { audience, scope, clientId, clientKey: f.options.authority.publicKey, issuerKey: pem(issuer.publicKey), revision: p.hash(document), recoveryPolicy: policy });
  const authority = openAuthority(filename, key.privateKey), server = await serve(authority);
  const client = createFixtureClient({ url: 'http://127.0.0.1:' + server.address().port + '/rpc', audience, clientId, privateKey: f.options.privateKey, authorityPublicKey: pem(key.publicKey) });
  const action = kind === 'add' ? 'prepare-add-phone' : 'prepare-setup';
  return { bundle, next, document, client, action, policy, signBundle, filename,
    mobile: () => require('./mobile-harness.cjs').mobileHarness({ identity: f.phone, credentialId: 'fixture-phone', authority: f.options.authority }),
    servicePublicKey: Buffer.from(key.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64'),
    receipt: async challenge => {
      const request = p.request(f.options.privateKey, audience, clientId, 'receipt', { scope, transactionId: bundle.context.transactionId, challenge });
      const response = await fetch('http://127.0.0.1:' + server.address().port + '/rpc', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(request), signal: AbortSignal.timeout(3000) });
      if (!response.ok) throw Error('Receipt refused');
      return { request, reply: await response.json() };
    },
    submit: value => client.call(action, { scope, bundle: value || bundle }),
    close: async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); authority.close(); } };
}
for (const kind of ['setup','rotate','add']) {
  test(kind + ': independently derived document matches actual Keyless store', async () => {
    const x = await prepare(kind);
    try {
      const receipt = { scope, transactionId: x.bundle.context.transactionId, challenge: c.randomBytes(32).toString('hex') };
      await assert.rejects(x.client.call('receipt', receipt));
      assert.equal((await x.submit()).nextRevision, p.hash(x.next));
      await assert.rejects(x.client.call('receipt', receipt));
      assert(!await x.client.accepts(scope, x.document));
      await x.client.call('finish', { scope, transactionId: x.bundle.context.transactionId, installedRevision: p.hash(x.next) });
      assert.equal((await x.client.call('receipt', receipt)).transactionId, receipt.transactionId);
      await assert.rejects(x.client.call('receipt', { ...receipt, transactionId: 'unrelated' }));
      assert(await x.client.accepts(scope, x.next)); await assert.rejects(x.submit());
      const before = JSON.parse(x.document), after = JSON.parse(x.next);
      if (kind === 'add') { assert.deepEqual(after.recovery, before.recovery); assert.deepEqual(after.credentials.slice(0, -1), before.credentials); }
      else assert.deepEqual(after.credentials, before.credentials);
    } finally { await x.close(); }
  });
  test(kind + ': missing proofs cannot change trust', async () => {
    const x = await prepare(kind);
    try {
      for (const field of Object.keys(x.bundle).filter(key => key.endsWith('Signature'))) await assert.rejects(x.submit({ ...x.bundle, [field]: Buffer.alloc(64).toString('base64') }));
      assert(await x.client.accepts(scope, x.document));
    } finally { await x.close(); }
  });
  test(kind + ': a revoked authorizing phone cannot approve even with valid signatures', async () => {
    const x = await prepare(kind, doc => ({ ...doc, revoked: [doc.credentials[0]] }));
    try { await assert.rejects(x.submit()); assert(await x.client.accepts(scope, x.document)); }
    finally { await x.close(); }
  });
}
test('addition refuses existing candidates and self-authorization', async () => {
  const x = await prepare('add');
  try {
    const old = JSON.parse(x.document).credentials[0];
    await assert.rejects(x.submit(x.signBundle({ ...x.bundle, candidate: old })));
    await assert.rejects(x.submit(x.signBundle({ ...x.bundle, context: { ...x.bundle.context, authorizingCredentialId: x.bundle.candidate.credentialId } })));
    await assert.rejects(x.submit({ ...x.bundle, existingPhoneSignature: x.bundle.phoneSignature }));
    assert(await x.client.accepts(scope, x.document));
  } finally { await x.close(); }
});
test('addition cannot reintroduce a historically revoked candidate', async () => {
  const x = await prepare('add', (doc, bundle) => ({ ...doc, revoked: [bundle.candidate] }));
  try { await assert.rejects(x.submit()); assert(await x.client.accepts(scope, x.document)); }
  finally { await x.close(); }
});
test('setup rejects another account and successor-key substitution', async () => {
  const x = await prepare('setup');
  try {
    const context = { ...x.bundle.context, recoveryRecord: { ...x.bundle.context.recoveryRecord, credentialId: 'other-account' } };
    await assert.rejects(x.submit(x.signBundle({ ...x.bundle, context })));
    await assert.rejects(x.submit({ ...x.bundle, recoveryPublicKey: pem(c.generateKeyPairSync('ed25519').publicKey) }));
    await assert.rejects(x.submit({ ...x.bundle, scope: 'fixture:other' }));
    assert(await x.client.accepts(scope, x.document));
  } finally { await x.close(); }
});

for (const scenario of ['complete','altered-phone-proof','unfinished-commit','wrong-service-pin']) {
  test('mobile to HTTP relay to authority: ' + scenario, async () => {
    require('./build-mobile-fixture.cjs').buildMobile();
    const x = await prepare('setup'), mobile = x.mobile();
    let relay, approvals = 0;
    try {
      const request = { type: 'keyless-anchor-mobile-setup-test-v1', audience, scope, generation: 0,
        recoveryPublicKey: x.bundle.recoveryPublicKey, desktopBindingSignature: x.bundle.desktopBindingSignature,
        request: { type: 'keyless-recovery-setup-request-v1', context: x.bundle.context, signature: x.bundle.desktopSignature } };
      const review = await mobile.load('recovery-setup-authority').reviewAuthorityRecoverySetup(JSON.stringify(request), { audience, scope });
      const response = await review.approve();
      assert.equal(mobile.events.filter(item => item === 'biometric').length, 1);
      assert(mobile.buffer().every(value => value === 0));
      relay = await require('./phone-relay.cjs').servePhoneRelay({ transactionId: response.transactionId, expiresAt: x.bundle.context.expiresAt,
        approve: async phone => {
          approvals++;
          const pending = await x.submit({ ...x.bundle,
            phoneSignature: scenario === 'altered-phone-proof' ? Buffer.alloc(64).toString('base64') : phone.signature,
            phoneBindingSignature: phone.phoneBindingSignature });
          if (scenario !== 'unfinished-commit') {
            assert.equal(pending.nextRevision, p.hash(x.next));
            await x.client.call('finish', { scope, transactionId: phone.transactionId, installedRevision: p.hash(x.next) });
          }
        }, receipt: x.receipt });
      const exchange = mobile.load('fixture-phone-transport').fixturePhoneTransport(relay);
      const pin = scenario === 'wrong-service-pin' ? Buffer.from(c.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') : x.servicePublicKey;
      const complete = () => mobile.load('authority-completion').submitConfirmed(response, { audience, scope, generation: 0, transactionId: response.transactionId }, pin, exchange);
      if (scenario === 'complete') {
        await complete(); await complete(); assert.equal(approvals, 1);
        assert(await x.client.accepts(scope, x.next)); assert(!await x.client.accepts(scope, x.document));
      } else {
        await assert.rejects(complete()); assert.equal(approvals, 1);
        const state = await x.client.call('read', { scope });
        assert.equal(state.phase, scenario === 'unfinished-commit' ? 'pending' : 'active');
        assert.equal(state.generation, scenario === 'wrong-service-pin' ? 1 : 0);
      }
    } finally { if (relay) await relay.close(); await x.close(); }
  });
}

test('recovery setup cannot restore a retired code after a later rotation', async () => {
  const x = await prepare('setup');
  try {
    const first = await x.submit();
    await x.client.call('finish', { scope, transactionId: x.bundle.context.transactionId, installedRevision: first.nextRevision });
    const { generateRecoveryCode } = require(path.join(repo, 'tools/enrollment/shared/recovery-code.cjs'));
    const fresh = generateRecoveryCode(x.bundle.context.recoveryRecord);
    const second = x.signBundle({ ...x.bundle, generation: 1, recoveryPublicKey: possession.publicKey(fresh.code, scope),
      context: { ...x.bundle.context, transactionId: c.randomUUID(), trustRevision: first.nextRevision, recoveryRecord: fresh.record } }, fresh.code);
    const pending = await x.submit(second);
    // Retrying the same prepared operation must not try to reserve its key again.
    assert.equal((await x.submit(second)).nextRevision, pending.nextRevision);
    await x.client.call('finish', { scope, transactionId: second.context.transactionId, installedRevision: pending.nextRevision });
    const retired = x.signBundle({ ...x.bundle, generation: 2,
      context: { ...x.bundle.context, transactionId: c.randomUUID(), trustRevision: pending.nextRevision } });
    // All signatures are freshly valid. Only historical key reuse should stop this.
    await assert.rejects(x.submit(retired));
    const current = await x.client.call('read', { scope });
    assert.equal(current.phase, 'active'); assert.equal(current.generation, 2); assert.equal(current.revision, pending.nextRevision);
    const { DatabaseSync } = require('node:sqlite');
    const db = new DatabaseSync(x.filename);
    try { assert.equal(db.prepare('SELECT COUNT(*) AS n FROM recovery_keys WHERE scope=?').get(scope).n, 2); }
    finally { db.close(); }
  } finally { await x.close(); }
});

test('authority refuses older schemas rather than inventing missing recovery history', async () => {
  const { DatabaseSync } = require('node:sqlite');
  const filename = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-old-schema-')), 'authority.sqlite');
  const db = new DatabaseSync(filename); db.exec('PRAGMA user_version=1'); db.close();
  assert.throws(() => openAuthority(filename, c.generateKeyPairSync('ed25519').privateKey), /history schema/);
});

for(const interruption of ['saved','prepared','staged','installed','finished']){
  test('durable installation resumes after '+interruption,async()=>{
    const x=await prepare('setup'),directory=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-durable-'));
    const {durableInstall}=require('./durable-install.cjs');
    const target=path.join(directory,'trusted-phone-keys.json');fs.writeFileSync(target,x.document);
    let local=durableInstall(directory,scope,x.client);
    try{
      const plan={scope,action:x.action,bundle:x.bundle,nextDocument:x.next.toString('utf8')};
      local.save(plan);
      local.close();local=null;
      if(interruption!=='saved'){
        const {fork}=require('node:child_process');
        await new Promise((resolve,reject)=>{
          const child=fork(path.join(__dirname,'install-crash-worker.cjs'),[directory,scope,interruption],{stdio:['ignore','ignore','ignore','ipc']});
          const timer=setTimeout(()=>{child.kill();reject(Error('Crash worker timed out'));},10000);
          child.on('message',async message=>{
            try{const state=await x.client.call(message.action,message.args);if(child.connected)child.send({id:message.id,state});}
            catch(error){if(child.connected)child.send({id:message.id,error:error.message});}
          });
          child.once('error',error=>{clearTimeout(timer);reject(error);});
          child.once('exit',code=>{clearTimeout(timer);code===17?resolve():reject(Error('Unexpected worker exit '+code));});
        });
      }
      local=durableInstall(directory,scope,x.client);
      const state=await local.resume();assert.equal(state.generation,1);assert.equal(state.phase,'active');
      assert.deepEqual(fs.readFileSync(target),x.next);
      assert.equal((await local.resume()).generation,1);
      assert(!await x.client.accepts(scope,x.document));
      assert.throws(()=>local.save({...plan,nextDocument:'different'}),/overwritten/);
    }finally{local?.close();await x.close();}
  });
}
test('durable installation rejects wrong candidate bytes without installing them',async()=>{
  const x=await prepare('setup'),directory=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-durable-invalid-'));
  const {durableInstall}=require('./durable-install.cjs'),target=path.join(directory,'trusted-phone-keys.json');
  fs.writeFileSync(target,x.document);const local=durableInstall(directory,scope,x.client);
  try{
    local.save({scope,action:x.action,bundle:x.bundle,nextDocument:'tampered'});
    await assert.rejects(local.resume(),/does not match/);
    assert.equal(fs.readFileSync(target,'utf8'),x.document);
    assert.equal((await x.client.call('read',{scope})).phase,'pending');
  }finally{local.close();await x.close();}
});

for(const interruption of ['prepared','installed','finished']){
  test('phone HTTP retry resumes durable setup after '+interruption,async()=>{
    require('./build-mobile-fixture.cjs').buildMobile();
    const x=await prepare('setup'),mobile=x.mobile(),directory=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-durable-phone-'));
    const target=path.join(directory,'trusted-phone-keys.json');fs.writeFileSync(target,x.document);
    let relay;
    try{
      const encoded=JSON.stringify({type:'keyless-anchor-mobile-setup-test-v1',audience,scope,generation:0,recoveryPublicKey:x.bundle.recoveryPublicKey,desktopBindingSignature:x.bundle.desktopBindingSignature,
        request:{type:'keyless-recovery-setup-request-v1',context:x.bundle.context,signature:x.bundle.desktopSignature}});
      const approval=await mobile.load('recovery-setup-authority').reviewAuthorityRecoverySetup(encoded,{audience,scope}),response=await approval.approve();
      const options={directory,policy:x.policy,bundle:x.bundle,client:x.client,receipt:x.receipt};
      relay=await require('./durable-phone-setup.cjs').serveDurablePhoneSetup({...options,checkpoint:phase=>{if(phase===interruption)throw Error('Interrupted');}});
      const send=()=>mobile.load('authority-completion').submitConfirmed(response,{audience,scope,generation:0,transactionId:response.transactionId},x.servicePublicKey,mobile.load('fixture-phone-transport').fixturePhoneTransport(relay));
      await assert.rejects(send());
      await relay.close();relay=undefined;
      relay=await require('./durable-phone-setup.cjs').serveDurablePhoneSetup(options);
      await send();await send();
      assert.equal((await x.client.call('read',{scope})).generation,1);
      assert.deepEqual(fs.readFileSync(target),x.next);
      assert.equal(mobile.events.filter(value=>value==='biometric').length,1);
    }finally{if(relay)await relay.close();await x.close();}
  });
}
