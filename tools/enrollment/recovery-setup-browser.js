'use strict';
const base = '/keyless-recovery-setup', status = document.getElementById('status'), button = document.getElementById('approve');
let context, client;
async function existingClient() {
  if (!(await indexedDB.databases()).some(item => item.name === 'keyless-browser-agent-v1')) throw Error('Use your registered Chrome profile.');
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open('keyless-browser-agent-v1');
    request.onupgradeneeded = () => { request.transaction.abort(); reject(Error('Existing browser key required.')); };
    request.onerror = () => reject(Error('Could not read browser key.')); request.onsuccess = () => resolve(request.result);
  });
  try { return await new Promise((resolve, reject) => {
    const request = db.transaction('client', 'readonly').objectStore('client').get('active');
    request.onsuccess = () => resolve(request.result); request.onerror = () => reject(Error('Could not read browser key.'));
  }); } finally { db.close(); }
}
async function initialize() {
  if (location.origin !== 'http://localhost:4000') throw Error('Use http://localhost:4000/keyless-recovery-setup');
  const response = await fetch(base + '/context', { cache: 'no-store' });
  if (!response.ok) throw Error('Recovery test unavailable.');
  const data = await response.json(); context = data.context; client = await existingClient();
  if (!client || client.clientId !== data.clientId || client.origin !== location.origin || !(client.privateKey instanceof CryptoKey) ||
      client.privateKey.type !== 'private' || client.privateKey.extractable || client.privateKey.algorithm.name !== 'ECDSA' ||
      client.privateKey.algorithm.namedCurve !== 'P-256' || !client.privateKey.usages.includes('sign')) throw Error('Original registered browser key required.');
  const publicKey = await crypto.subtle.importKey('jwk', client.publicKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
  const bytes = await crypto.subtle.exportKey('spki', publicKey); // Public key only.
  const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), byte => byte.toString(16).padStart(2, '0')).join('');
  if (hash !== context.browserKeyFingerprint) throw Error('Browser key does not match the setup.');
  document.getElementById('qr').src = base + '/request.svg';
  status.textContent = 'On your phone: M → Review phone setup → Set up recovery. Scan this QR and approve, then paste the signed response below.';
  button.disabled = false;
}
button.addEventListener('click', async () => {
  button.disabled = true;
  try {
    if (!context || Date.now() >= context.expiresAt) throw Error('Setup expired. Start again in the Windows terminal.');
    const phoneResponse = JSON.parse(document.getElementById('response').value);
    if (phoneResponse.type !== 'keyless-recovery-setup-response-v1' || phoneResponse.transactionId !== context.transactionId || phoneResponse.credentialId !== context.recoveryRecord.credentialId) throw Error('Use the phone approval for this recovery setup.');
    const r = context.recoveryRecord;
    const recoveryRecord = { version: 1, id: r.id, appId: r.appId, origin: r.origin, desktopDeviceId: r.desktopDeviceId, credentialId: r.credentialId, publicKey: r.publicKey, salt: r.salt, hash: r.hash };
    const setup = JSON.stringify({ type: 'keyless-enable-recovery-v1', transactionId: context.transactionId, nonce: context.nonce,
      expiresAt: context.expiresAt, appId: context.appId, origin: context.origin, desktopDeviceId: context.desktopDeviceId,
      browserKeyFingerprint: context.browserKeyFingerprint, trustRevision: context.trustRevision, recoveryRecord });
    const signed = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, client.privateKey,
      new TextEncoder().encode(JSON.stringify({ type: 'keyless-recovery-setup-browser-v1', setup })));
    const browserSignature = btoa(String.fromCharCode(...new Uint8Array(signed)));
    status.textContent = 'Check your Windows terminal. Save the rehearsal recovery code and confirm there.';
    const response = await fetch(base + '/respond', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ clientId: client.clientId, phoneResponse, browserSignature, code: document.getElementById('code').value.trim() }) });
    if (!response.ok || (await response.json()).status !== 'recovery-enabled') throw Error('Recovery setup was refused, cancelled or expired.');
    document.getElementById('response').value = ''; document.getElementById('code').value = '';
    status.textContent = 'PASS: recovery-code setup verified and saved in the disposable test store. Your live recovery settings are unchanged.';
  } catch (error) { status.textContent = error instanceof SyntaxError ? 'The phone response is not valid JSON. Restart the test.' : error.message || 'Setup failed.'; }
});
void initialize().catch(error => { status.textContent = error.message || 'Recovery test unavailable.'; button.disabled = true; });
