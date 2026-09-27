'use strict';
// EXPERIMENT ONLY. No live enrollment/migration uses this derivation or protocol.
const c = require('node:crypto');
function withKey(code, scope, use) {
  if (typeof scope !== 'string' || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(scope) || typeof code !== 'string' || !/^KEYLESS-R1-(?:[A-F0-9]{8}-){5}[A-F0-9]{8}$/.test(code)) throw Error('Generated fixture recovery code required');
  const secret = Buffer.from(code.slice(11).replaceAll('-', ''), 'hex');
  const seed = Buffer.from(c.hkdfSync('sha256', secret, Buffer.from('keyless-anchor-fixture-recovery-v1'), Buffer.from(scope), 32));
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  try { return use(c.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })); }
  finally { secret.fill(0); seed.fill(0); der.fill(0); }
  // JS strings and internal KeyObject allocation cannot be explicitly wiped.
}
function publicKey(code, scope) { return withKey(code, scope, key => c.createPublicKey(key).export({ type: 'spki', format: 'pem' })); }
function sign(code, scope, bytes) { return withKey(code, scope, key => c.sign(null, bytes, key).toString('base64')); }
module.exports = { publicKey, sign };
