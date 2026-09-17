'use strict';
const base = '/keyless-recovery-replacement', status = document.getElementById('status'), button = document.getElementById('approve');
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
  if (location.origin !== 'http://localhost:4000') throw Error('Use http://localhost:4000/keyless-recovery-replacement');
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
  document.getElementById('details').textContent = 'Replacing ' + context.oldCredentialId + ' with ' + context.candidate.credentialId + ' (simulated).';
  status.textContent = 'Continue, then approve the replacement in your Windows terminal.';
  button.disabled = false;
}
button.addEventListener('click', async () => {
  button.disabled = true;
  try {
    if (!context || Date.now() >= context.expiresAt) throw Error('Rehearsal expired. Restart it in the terminal.');
    const bytes = new TextEncoder().encode(JSON.stringify({ type: 'keyless-recovery-replacement-browser-v1', context }));
    const signed = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, client.privateKey, bytes);
    const browserSignature = btoa(String.fromCharCode(...new Uint8Array(signed)));
    status.textContent = 'In your Windows terminal: enter your saved test recovery code, save its replacement, and confirm.';
    const response = await fetch(base + '/respond', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ clientId: client.clientId, browserSignature }) });
    if (!response.ok || (await response.json()).status !== 'phone-recovered') throw Error('Recovery refused, cancelled or expired. Restart the rehearsal.');
    status.textContent = 'PASS: simulated replacement saved, old phone removed from the test store, old recovery code rejected. Live trust is unchanged.';
  } catch (error) { status.textContent = error.message || 'Recovery failed.'; }
});
void initialize().catch(error => { status.textContent = error.message || 'Recovery unavailable.'; button.disabled = true; });
