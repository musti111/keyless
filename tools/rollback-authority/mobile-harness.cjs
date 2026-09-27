'use strict';
// Native APIs are mocked. Crypto and transpiled mobile code are real.
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm'), c = require('node:crypto');
const { createRequire } = require('node:module'), assert = require('node:assert/strict');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs'), local = createRequire(path.join(repo, 'mobile/package.json'));
const ts = local('typescript'), base64 = local('base64-js');
function mobileHarness({ identity, credentialId, authority, authenticate = async () => ({ success: true }) }) {
  const jwk = identity.privateKey.export({ format: 'jwk' }), secret = Buffer.concat([Buffer.from(jwk.d, 'base64url'), Buffer.from(jwk.x, 'base64url')]).toString('base64');
  const values = { keyless_credential_id: credentialId, keyless_public_key: Buffer.from(jwk.x, 'base64url').toString('base64'), keyless_private_key: secret };
  const events = [], cache = new Map(); let clock = Date.now(), secretBuffer;
  function load(name) {
    if (cache.has(name)) return cache.get(name);
    const source = fs.readFileSync(path.join(__dirname, 'mobile', name + '.ts'), 'utf8');
    const compiled = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true }, reportDiagnostics: true });
    assert(!compiled.diagnostics?.some(d => d.category === ts.DiagnosticCategory.Error));
    const exports = {}; cache.set(name, exports);
    vm.runInNewContext(compiled.outputText, { exports, URL, TextEncoder, Uint8Array, fetch, AbortController, setTimeout, clearTimeout, Date: class extends Date { static now() { return clock; } }, require: dependency => {
      if (dependency === 'expo-secure-store') return { getItemAsync: async key => { events.push(key); return values[key]; } };
      if (dependency === 'expo-local-authentication') return { hasHardwareAsync: async () => true, isEnrolledAsync: async () => true, authenticateAsync: options => {
        assert.equal(options.disableDeviceFallback, true); assert.equal(options.biometricsSecurityLevel, 'strong'); events.push('biometric'); return authenticate(); } };
      if (dependency === 'base64-js') return { ...base64, toByteArray: value => { const bytes = base64.toByteArray(value); if (value === secret) secretBuffer = bytes; return bytes; } };
      if (dependency === 'tweetnacl') return local(dependency);
      if (dependency === 'expo-crypto') return { CryptoDigestAlgorithm: { SHA256: 'sha256' }, getRandomBytes: size => new Uint8Array(c.randomBytes(size)), digest: async (_, data) => new Uint8Array(c.createHash('sha256').update(data).digest()) };
      if (dependency === './enrollment-authority') return { loadEnrollmentAuthority: async () => ({ appId: authority.appId, origin: authority.origin, desktopDeviceId: authority.desktopDeviceId,
        publicKey: Buffer.from(c.createPublicKey(authority.publicKey).export({ format: 'jwk' }).x, 'base64url').toString('base64') }) };
      if (['./authority-envelope','./additional-phone-authority'].includes(dependency)) return load(dependency.slice(2));
      throw Error('Unexpected fixture dependency: ' + dependency);
    } });
    return exports;
  }
  return { load, events, values, advance: n => clock += n, buffer: () => secretBuffer };
}
module.exports = { mobileHarness };
