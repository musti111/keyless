'use strict';
const fs = require('node:fs'), path = require('node:path');
function buildMobile() {
  const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
  let source = fs.readFileSync(path.join(repo, 'mobile/src/crypto/recovery-setup.ts'), 'utf8').replaceAll('\r\n', '\n');
  function replace(old, next) {
    if (source.split(old).length !== 2) throw Error('Mobile source changed; fixture patch requires review');
    source = source.replace(old, next);
  }
  replace('export async function reviewRecoverySetupRequest(encoded: string) {', 'export async function reviewAuthorityRecoverySetup(encoded: string, expected: Readonly<{audience: string; scope: string}>) {');
  replace("if (typeof encoded !== 'string' || encoded.length > 4096) throw Error('Invalid request');\n  const source = JSON.parse(encoded);", `if (typeof encoded !== 'string' || encoded.length > 8192) throw Error('Invalid request');
  const envelope = JSON.parse(encoded);
  if (!envelope || Object.keys(envelope).sort().join(',') !== 'audience,desktopBindingSignature,generation,recoveryPublicKey,request,scope,type' || envelope.type !== 'keyless-anchor-mobile-setup-test-v1') throw Error('Invalid test request');
  if (!expected || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(expected.scope) || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(expected.audience) || envelope.scope !== expected.scope || envelope.audience !== expected.audience || !Number.isSafeInteger(envelope.generation) || envelope.generation < 0 || envelope.generation >= Number.MAX_SAFE_INTEGER) throw Error('Wrong authority scope');
  if (typeof envelope.recoveryPublicKey !== 'string' || envelope.recoveryPublicKey.length > 160) throw Error('Invalid recovery key');
  const pem = envelope.recoveryPublicKey.match(/^-----BEGIN PUBLIC KEY-----\\n([A-Za-z0-9+/=\\n]+)\\n-----END PUBLIC KEY-----\\n$/);
  if (!pem) throw Error('Invalid recovery key');
  const der = decoded(pem[1].replace(/\\n/g, ''), 44);
  const prefix = [48,42,48,5,6,3,43,101,112,3,33,0];
  if (!prefix.every((value, index) => der[index] === value)) throw Error('Invalid recovery key');
  const source = envelope.request;`);
  replace("const recoveryRecord: RecoveryRecord = Object.freeze", `const bindingText = JSON.stringify({ type: 'keyless-anchor-setup-binding-test-v1', audience: envelope.audience, scope: envelope.scope, generation: envelope.generation, context: source.context, recoveryPublicKey: envelope.recoveryPublicKey });
  const bindingBytes = new TextEncoder().encode(bindingText);
  if (!nacl.sign.detached.verify(bindingBytes, decoded(envelope.desktopBindingSignature, 64), decoded(authority.publicKey, 32))) throw Error('Unverified authority binding');
  const recoveryRecord: RecoveryRecord = Object.freeze`);
  replace('return { context, cancel()', 'return { context, authorityScope: Object.freeze({audience: envelope.audience as string, scope: envelope.scope as string, generation: envelope.generation as number}), cancel()');
  replace("return { type: 'keyless-recovery-setup-response-v1', transactionId: context.transactionId, credentialId, signature: fromByteArray(signature) };", `const bindingSignature = nacl.sign.detached(bindingBytes, secret);
      if (!nacl.sign.detached.verify(bindingBytes, bindingSignature, decoded(publicKey!, 32))) throw Error('Phone identity mismatch');
      return { type: 'keyless-anchor-mobile-setup-response-test-v1', transactionId: context.transactionId, credentialId, signature: fromByteArray(signature), phoneBindingSignature: fromByteArray(bindingSignature) };`);
  source = '// GENERATED DISPOSABLE IPHONE PROTOCOL FIXTURE. No live navigation uses it.\n' + source;
  const directory = path.join(__dirname, 'mobile'); fs.mkdirSync(directory, { recursive: true });
  const filename = path.join(directory, 'recovery-setup-authority.ts'); fs.writeFileSync(filename, source);
  return filename;
}
module.exports = { buildMobile };
if (require.main === module) console.log(buildMobile());
