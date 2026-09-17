'use strict';
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm'), assert = require('node:assert/strict'), crypto = require('node:crypto');
const { createRequire } = require('node:module');
const { fixture } = require('./recovery-replacement.cjs');
const root = path.resolve(__dirname, '../../..'), local = createRequire(path.join(root, 'mobile/package.json'));
const ts = local('typescript'), base64 = local('base64-js');
const source = ts.transpileModule(fs.readFileSync(path.join(root, 'mobile/src/crypto/recovery-replacement.ts'), 'utf8'),
  { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true } }).outputText;
function mobile(f, authenticate = async () => ({ success: true }), wrongPhone = false) {
  const jwk = f.replacementPhone.privateKey.export({ format: 'jwk' });
  const secret = Buffer.concat([Buffer.from(jwk.d, 'base64url'), Buffer.from(jwk.x, 'base64url')]).toString('base64');
  let privateReads = 0, prompts = 0, secretBuffer;
  const values = { keyless_credential_id: wrongPhone ? 'wrong' : 'replacement-fixture', keyless_public_key: Buffer.from(jwk.x, 'base64url').toString('base64'), keyless_private_key: secret };
  const exports = {};
  vm.runInNewContext(source, { exports, URL, Date, TextEncoder, Uint8Array, require: name => {
    if (name === 'expo-secure-store') return { getItemAsync: async key => { if (key === 'keyless_private_key') privateReads++; return values[key]; } };
    if (name === 'expo-local-authentication') return { hasHardwareAsync: async () => true, isEnrolledAsync: async () => true,
      authenticateAsync: options => { prompts++; assert.equal(options.disableDeviceFallback, true); assert.equal(options.biometricsSecurityLevel, 'strong'); assert.match(options.promptMessage, /Recover/); return authenticate(); } };
    if (name === 'base64-js') return { ...base64, toByteArray: value => { const result = base64.toByteArray(value); if (value === secret) secretBuffer = result; return result; } };
    if (name === 'tweetnacl') return local(name);
    if (name === './enrollment-authority') return { loadEnrollmentAuthority: async () => ({ appId: f.options.authority.appId, origin: f.options.authority.origin,
      desktopDeviceId: f.options.authority.desktopDeviceId, publicKey: Buffer.from(crypto.createPublicKey(f.options.authority.publicKey).export({ format: 'jwk' }).x, 'base64url').toString('base64') }) };
    throw Error(name);
  } });
  return { api: exports, privateReads: () => privateReads, prompts: () => prompts, buffer: () => secretBuffer, values };
}
(async () => {
  let f = await fixture(), m = mobile(f);
  let approval = await m.api.reviewRecoveryReplacementRequest(JSON.stringify({type:'keyless-recovery-replacement-request-v1',context:f.context,signature:f.session.publicContext.desktopSignature}));
  const response = await approval.approve();
  assert.equal((await f.submit({ ...f.body, phoneSignature: response.signature })).status, 'phone-recovered');
  assert.equal(m.privateReads(), 1); assert(m.buffer().every(byte => byte === 0));
  await assert.rejects(approval.approve());
  f = await fixture(); m = mobile(f, async () => ({ success: false }));
  approval = await m.api.reviewRecoveryReplacementRequest(JSON.stringify({type:'keyless-recovery-replacement-request-v1',context:f.context,signature:f.session.publicContext.desktopSignature})); await assert.rejects(approval.approve()); assert.equal(m.privateReads(), 0);
  f = await fixture(); m = mobile(f, undefined, true);
  approval = await m.api.reviewRecoveryReplacementRequest(JSON.stringify({type:'keyless-recovery-replacement-request-v1',context:f.context,signature:f.session.publicContext.desktopSignature})); await assert.rejects(approval.approve()); assert.equal(m.prompts(), 0); assert.equal(m.privateReads(), 0);
  f = await fixture(); let release; m = mobile(f, () => new Promise(resolve => { release = resolve; }));
  approval = await m.api.reviewRecoveryReplacementRequest(JSON.stringify({type:'keyless-recovery-replacement-request-v1',context:f.context,signature:f.session.publicContext.desktopSignature}));
  const pending = approval.approve(); while (!release) await new Promise(resolve => setImmediate(resolve));
  approval.cancel(); release({ success: true }); await assert.rejects(pending); assert.equal(m.privateReads(), 0);
  for (const modify of [r => ({ ...r, type: 'keyless-enrollment-request-v1' }),
    r => ({ ...r, context: { ...r.context, origin: 'http://evil.test' } }),
    r => ({ ...r, context: { ...r.context, replacementRecord: { ...r.context.replacementRecord, hash: '0'.repeat(64) } } }),
    r => ({ ...r, signature: Buffer.alloc(64).toString('base64') }),
    r => ({ ...r, extra: 'not permitted' })]) {
    f = await fixture(); m = mobile(f); await assert.rejects(m.api.reviewRecoveryReplacementRequest(JSON.stringify(modify({type:'keyless-recovery-replacement-request-v1',context:f.context,signature:f.session.publicContext.desktopSignature})))); assert.equal(m.privateReads(), 0);
  }
  console.log('PASS: actual mobile signer matches Node recovery protocol; explicit recovery biometric approval precedes private read; wrong phone, tampering, cancellation and retry refused; secret buffer cleared.');
})().catch(error => { console.error(error); process.exitCode = 1; });
