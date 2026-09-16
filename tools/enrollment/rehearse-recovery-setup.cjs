'use strict';
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const { createPrivateKey } = require('node:crypto');
const { check } = require('./check-live-setup.cjs');
const { createRecoveryStore } = require('./shared/recovery-store.cjs');
const { createRecoverySetupSession } = require('./shared/recovery-setup-session.cjs');
const { createRecoverySetupServer } = require('./shared/recovery-setup-server.cjs');
const { createLocalRecoveryPrompt } = require('./shared/local-recovery-prompt.cjs');
const { listenLoopback } = require('./shared/loopback-listener.cjs');
async function main() {
  if (process.argv.length !== 4 || !process.stdin.isTTY || !process.stdout.isTTY) throw Error('Run in a dedicated terminal: node tools/enrollment/rehearse-recovery-setup.cjs PATH_TO_KEYLESS TRUSTED_PHONE_CREDENTIAL');
  const root = path.resolve(process.argv[2]); check(root);
  const state = createRecoveryStore(path.join(root, 'web-demo/.keyless')).snapshot();
  if (!state.credentials.some(phone => phone.credentialId === process.argv[3])) throw Error('Select an existing trusted phone.');
  const storedAuthority = JSON.parse(fs.readFileSync(path.join(root, 'web-demo/.keyless/trusted-enrollment-desktop.json'), 'utf8'));
  // Explicit simulation only. No live recovery authority is provisioned or changed.
  const authority = { ...storedAuthority, purpose: 'keyless-local-recovery-v1' };
  const records = JSON.parse(fs.readFileSync(path.join(root, 'desktop/.keyless/web-browser-client.json'), 'utf8'));
  const registeredBrowser = Array.isArray(records) ? records[0] : records;
  const privateKey = createPrivateKey(fs.readFileSync(path.join(root, 'desktop/.keyless/desktop-private.pem')));
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-recovery-rehearsal-'));
  fs.writeFileSync(path.join(directory, 'trusted-phone-keys.json'), JSON.stringify({ version: 1, credentials: state.credentials, recovery: state.recovery }), { mode: 0o600 });
  const session = createRecoverySetupSession({ authority, privateKey, registeredBrowser, store: createRecoveryStore(directory),
    credentialId: process.argv[3], confirmEnable: createLocalRecoveryPrompt() });
  const qr = require(require.resolve('qrcode', { paths: [path.join(root, 'desktop')] }));
  const svg = await qr.toString(JSON.stringify(session.request), { type: 'svg', errorCorrectionLevel: 'M', margin: 4, width: 760 });
  let listener;
  try { listener = await listenLoopback(() => createRecoverySetupServer(session, svg)); }
  catch (error) { session.cancel(); if (error.code === 'EADDRINUSE') throw Error('Stop the Windows launcher first: port 4000 is busy. No process was stopped.'); throw error; }
  console.log('RECOVERY SETUP REHEARSAL: live trust and recovery settings remain unchanged.');
  console.log('Open http://localhost:4000/keyless-recovery-setup in your registered Chrome profile.');
  console.log('On iPhone: M → Review phone setup → Set up recovery. Scan the QR and approve.');
  console.log('Local setup code (for the browser): '+session.setupCode);
  console.log('Disposable directory: '+directory);
  console.log('Expires in five minutes. After browser approval, save the test recovery code shown in this terminal.');
  const stop = () => { session.cancel(); void listener.close(); };
  const timer = setTimeout(() => { console.log('Rehearsal ended. Restart your normal Windows launcher.'); stop(); }, Math.max(1, session.request.context.expiresAt - Date.now()));
  process.once('SIGINT', () => { clearTimeout(timer); stop(); });
  process.once('SIGTERM', () => { clearTimeout(timer); stop(); });
}
if (require.main === module) main().catch(error => { console.error(error.message); process.exitCode = 1; });
