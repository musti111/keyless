const { repoFile } = require('./paths.cjs');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { stripTypeScriptTypes } = require('node:module');
async function main() {
  const text = fs.readFileSync(repoFile('web-demo/src/index.ts'), 'utf8');
  stripTypeScriptTypes(text);
  const from = text.indexOf('    async function createBrowserKeyMaterial()');
  const to = text.indexOf('    // ================================================', from);
  let privateExports = 0;
  const subtle = new Proxy(crypto.webcrypto.subtle, { get(target, prop) {
    if (prop === 'exportKey') return async (format, key) => {
      if (key.type === 'private') privateExports++;
      return target.exportKey(format, key);
    };
    const value = Reflect.get(target, prop);
    return typeof value === 'function' ? value.bind(target) : value;
  } });
  const context = vm.createContext({ crypto: { subtle } });
  vm.runInContext(text.slice(from, to), context);
  const material = await vm.runInContext('createBrowserKeyMaterial()', context);
  assert.equal(privateExports, 0);
  assert.equal(material.privateKey.extractable, false);
  assert.equal(Object.hasOwn(material.publicKeyJwk, 'd'), false);
  for (const format of ['jwk', 'pkcs8']) {
    await assert.rejects(crypto.webcrypto.subtle.exportKey(format, material.privateKey), { name: 'InvalidAccessError' });
  }
  const persisted = structuredClone(material); // CryptoKey cloning used by IndexedDB; no real browser storage modified.
  assert.equal(persisted.privateKey.extractable, false);
  const message = Buffer.from('Keyless test: registration and request signing');
  const publicKey = crypto.createPublicKey({ key: persisted.publicKeyJwk, format: 'jwk' });
  for (const key of [material.privateKey, persisted.privateKey]) {
    const signature = await crypto.webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, message);
    assert.ok(crypto.verify('sha256', message, { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature)));
  }
  console.log('PASS: TypeScript parsing; zero private exports during creation; private JWK/PKCS8 exports rejected; public JWK contains no private scalar; original and cloned keys sign verifiable messages.');
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
