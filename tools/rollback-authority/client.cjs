'use strict';
const p = require('./protocol.cjs');
function createFixtureClient({ url, audience, clientId, privateKey, authorityPublicKey }) {
  const address = new URL(url);
  if (address.protocol !== 'http:' || address.hostname !== '127.0.0.1' || address.pathname !== '/rpc' || address.search || address.hash || address.username || address.password) throw Error('Fixture loopback URL required');
  async function call(action, args) {
    const envelope = p.request(privateKey, audience, clientId, action, args);
    const reply = await fetch(url, { method: 'POST', redirect: 'error', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(envelope), signal: AbortSignal.timeout(3000) });
    if (!reply.ok) throw Error('Authority refused request');
    const text = await reply.text();
    if (text.length > 16384) throw Error('Invalid authority response');
    return p.response(JSON.parse(text), authorityPublicKey, envelope);
  }
  async function accepts(scope, bytes) {
    // No cached fallback, including after a previously successful read.
    try { const state = await call('read', { scope }); return state.scope === scope && state.phase === 'active' && state.revision === p.hash(bytes); }
    catch { return false; }
  }
  async function authorizesPhone(scope, bytes, credentialId, publicKey) {
    try {
      if (!await accepts(scope, bytes)) return false;
      const document = JSON.parse(bytes.toString('utf8'));
      return document.version === 1 && Array.isArray(document.credentials) &&
        document.credentials.some(phone => phone.credentialId === credentialId && phone.publicKey === publicKey) &&
        !(document.revoked || []).some(phone => phone.credentialId === credentialId || phone.publicKey === publicKey);
    } catch { return false; }
  }
  return { call, accepts, authorizesPhone };
}
module.exports = { createFixtureClient };
