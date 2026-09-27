'use strict';
const fs = require('node:fs'), path = require('node:path');
function buildLifecycle() {
  const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs'), output = path.join(__dirname, 'mobile');
  fs.mkdirSync(output, { recursive: true });
  function edit(name, replacements, prelude = '') {
    let source = fs.readFileSync(path.join(repo, 'mobile/src/crypto', name + '.ts'), 'utf8').replaceAll('\r\n', '\n');
    for (const [old, next] of replacements) {
      if (source.split(old).length !== 2) throw Error('Mobile source changed; review fixture patch: ' + name + ' ' + old);
      source = source.replace(old, next);
    }
    fs.writeFileSync(path.join(output, name + '-authority.ts'), '// GENERATED DISPOSABLE MOBILE FIXTURE. Not installed.\n' + prelude + source);
  }
  edit('recovery-replacement', [
    ['export async function reviewRecoveryReplacementRequest(encoded: string) {', 'export async function reviewAuthorityRecoveryReplacement(encoded: string, expected: ExpectedAuthority) {'],
    ['encoded.length > 4096', 'encoded.length > 8192'],
    ['const source = JSON.parse(encoded);', "const { request: source, bindingBytes, authorityScope } = await reviewFixtureEnvelope(encoded, expected, 'recovery');"],
    ['return { context, cancel()', 'return { context, authorityScope, cancel()'],
    ["return { type: 'keyless-recovery-replacement-response-v1', transactionId: context.transactionId, credentialId, signature: fromByteArray(signature) };", "const boundSignature = nacl.sign.detached(bindingBytes, secret);\n      if (!nacl.sign.detached.verify(bindingBytes, boundSignature, decoded(publicKey!, 32))) throw Error('Phone identity mismatch');\n      return { type: 'keyless-anchor-mobile-recovery-response-test-v1', transactionId: context.transactionId, credentialId, signature: fromByteArray(signature), phoneBindingSignature: fromByteArray(boundSignature) };"]
  ], "import { reviewFixtureEnvelope, ExpectedAuthority } from './authority-envelope';\n");
  edit('additional-phone', [
    ["export function createAdditionalPhoneApproval(input: AdditionalPhoneContext, inputCandidate: Readonly<{credentialId:string;publicKey:string}>, role: 'phone'|'existing-phone') {", "export function createAuthorityAdditionalPhoneApproval(input: AdditionalPhoneContext, inputCandidate: Readonly<{credentialId:string;publicKey:string}>, role: 'phone'|'existing-phone', verifiedBinding: Uint8Array) {\n  const bindingBytes = new Uint8Array(verifiedBinding);"],
    ["return {type:'keyless-add-phone-response-v1',role,transactionId:context.transactionId,candidate,authorizingCredentialId:context.authorizingCredentialId,signature:fromByteArray(signature)};", "const boundSignature=nacl.sign.detached(bindingBytes,secret);\n        if(!nacl.sign.detached.verify(bindingBytes,boundSignature,publicBytes))throw Error('Phone identity mismatch');\n        return {type:'keyless-anchor-mobile-add-phone-response-test-v1',role,transactionId:context.transactionId,candidate,authorizingCredentialId:context.authorizingCredentialId,signature:fromByteArray(signature),bindingSignature:fromByteArray(boundSignature)};"]
  ]);
  edit('additional-phone-request', [
    ["import { createAdditionalPhoneApproval, AdditionalPhoneContext } from './additional-phone';", "import { createAuthorityAdditionalPhoneApproval, AdditionalPhoneContext } from './additional-phone-authority';"],
    ['export async function reviewAdditionalPhoneRequest(encoded:string) {', 'export async function reviewAuthorityAdditionalPhone(encoded:string, expected: ExpectedAuthority) {'],
    ['encoded.length>4096', 'encoded.length>8192'],
    ['const source=JSON.parse(encoded);', "const {request:source,bindingBytes,authorityScope}=await reviewFixtureEnvelope(encoded,expected,'add-phone');"],
    ['createAdditionalPhoneApproval(context,source.candidate,source.role)', 'createAuthorityAdditionalPhoneApproval(context,source.candidate,source.role,bindingBytes)'],
    ['return {...approval,fingerprint:', 'return {...approval,authorityScope,fingerprint:']
  ], "import { reviewFixtureEnvelope, ExpectedAuthority } from './authority-envelope';\n");
}
module.exports = { buildLifecycle };
if (require.main === module) { buildLifecycle(); console.log('Generated isolated mobile replacement and addition modules.'); }
