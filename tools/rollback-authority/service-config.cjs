'use strict';
// Validates a public deployment candidate. Does not provision trust or open a port.
const c = require('node:crypto'), p = require('./protocol.cjs');
function reviewServiceConfig(input) {
  p.exact(input, 'type,audience,scope,endpoint,publicKey');
  if (input.type !== 'keyless-authority-config-candidate-v1' || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(input.audience) || !/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(input.scope)) throw Error('Fixture configuration required');
  if (typeof input.endpoint !== 'string' || input.endpoint.length > 2048) throw Error('Invalid endpoint');
  const url = new URL(input.endpoint);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/rpc' ||
      (url.port && url.port !== '443') || !url.hostname.includes('.') || url.hostname.endsWith('.') ||
      url.hostname === 'localhost' || url.hostname.endsWith('.localhost') || url.hostname.endsWith('.local') ||
      /^[\d.]+$/.test(url.hostname) || url.hostname.includes(':')) throw Error('HTTPS DNS endpoint required');
  if (typeof input.publicKey !== 'string' || input.publicKey.length > 160 || !/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PUBLIC KEY-----\n$/.test(input.publicKey)) throw Error('Public Ed25519 key required');
  const key = c.createPublicKey(input.publicKey);
  if (key.asymmetricKeyType !== 'ed25519') throw Error('Ed25519 required');
  const canonicalKey = key.export({ type:'spki',format:'pem' });
  if (canonicalKey !== input.publicKey) throw Error('Canonical public key required');
  const config = Object.freeze({ type:input.type,audience:input.audience,scope:input.scope,endpoint:url.href,publicKey:canonicalKey });
  return Object.freeze({ config,
    publicKeyFingerprint: p.hash(key.export({type:'spki',format:'der'})),
    configurationFingerprint: p.hash(JSON.stringify(config)),
    mobilePublicKey: Buffer.from(key.export({format:'jwk'}).x,'base64url').toString('base64') });
}
module.exports = { reviewServiceConfig };
if(require.main===module){
  try {
    const fs=require('node:fs'),filename=process.argv[2];
    if(!filename || process.argv.length!==3)throw Error('Usage: node service-config.cjs <public-config.json>');
    if(fs.statSync(filename).size>4096)throw Error('Configuration too large');
    const result=reviewServiceConfig(JSON.parse(fs.readFileSync(filename,'utf8')));
    console.log(JSON.stringify({endpoint:result.config.endpoint,audience:result.config.audience,scope:result.config.scope,
      publicKeyFingerprint:result.publicKeyFingerprint,configurationFingerprint:result.configurationFingerprint,
      status:'Candidate validated only. No network check, deployment or trust installation performed.'},null,2));
  }catch(error){console.error(error.message);process.exitCode=1;}
}
