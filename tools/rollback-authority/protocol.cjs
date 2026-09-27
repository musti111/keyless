'use strict';
const { createHash, sign, verify, randomBytes } = require('node:crypto');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
function exact(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).sort().join(',') !== keys.split(',').sort().join(',')) throw Error('Invalid shape');
}
function id(value) { if (typeof value !== 'string' || !/^[a-zA-Z0-9:_-]{1,128}$/.test(value)) throw Error('Invalid identifier'); }
function revision(value) { if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) throw Error('Invalid revision'); }
function seal(value, privateKey) {
  const payload = JSON.stringify(value);
  return { payload, signature: sign(null, Buffer.from(payload), privateKey).toString('base64') };
}
function unseal(envelope, publicKey) {
  exact(envelope, 'payload,signature');
  if (typeof envelope.payload !== 'string' || Buffer.byteLength(envelope.payload) > 12000 || typeof envelope.signature !== 'string') throw Error('Invalid envelope');
  const signature = Buffer.from(envelope.signature, 'base64');
  if (signature.length !== 64 || signature.toString('base64') !== envelope.signature || !verify(null, Buffer.from(envelope.payload), publicKey, signature)) throw Error('Invalid signature');
  return JSON.parse(envelope.payload);
}
function request(privateKey, audience, clientId, action, args, now = Date.now()) {
  return seal({ type: 'keyless-anchor-request-test-v1', audience, clientId, action, args, issuedAt: now, nonce: randomBytes(32).toString('hex') }, privateKey);
}
function response(envelope, publicKey, requestEnvelope, now = Date.now()) {
  const message = unseal(envelope, publicKey);
  exact(message, 'type,requestHash,issuedAt,state');
  if (message.type !== 'keyless-anchor-response-test-v1' || message.requestHash !== hash(requestEnvelope.payload) ||
      !Number.isSafeInteger(message.issuedAt) || Math.abs(message.issuedAt - now) > 30000) throw Error('Stale or unrelated response');
  return message.state;
}
module.exports = { hash, exact, id, revision, seal, unseal, request, response };
