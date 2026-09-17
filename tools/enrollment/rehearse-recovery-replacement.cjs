'use strict';
const fs = require('node:fs'), path = require('node:path'), os = require('node:os'), c = require('node:crypto');
const { createRecoveryStore } = require('./shared/recovery-store.cjs');
const { verifyRecoveryCode } = require('./shared/recovery-code.cjs');
const { createRecoveryReplacementSession, signedBytes } = require('./shared/recovery-replacement-session.cjs');
const { createRecoveryReplacementServer } = require('./shared/recovery-replacement-server.cjs');
const { readTerminalLine } = require('./shared/private-terminal-input.cjs');
const { listenLoopback } = require('./shared/loopback-listener.cjs');
function sourceDirectory(value) {
  const directory = path.resolve(value), parent = fs.realpathSync(os.tmpdir());
  if (path.dirname(directory).toLowerCase() !== parent.toLowerCase() || !/^keyless-recovery-rehearsal-[a-z0-9]+$/i.test(path.basename(directory)) ||
      fs.lstatSync(directory).isSymbolicLink() || fs.realpathSync(directory).toLowerCase() !== directory.toLowerCase()) throw Error('Use the disposable recovery-setup directory printed by the previous rehearsal.');
  return directory;
}
async function main() {
  if (process.argv.length !== 4 || !process.stdin.isTTY || !process.stdout.isTTY) throw Error('Usage: node tools/enrollment/rehearse-recovery-replacement.cjs PATH_TO_KEYLESS RECOVERY_SETUP_TEMP_DIRECTORY');
  const root = path.resolve(process.argv[2]), source = sourceDirectory(process.argv[3]);
  const state = createRecoveryStore(source).snapshot();
  if (state.recovery.length !== 1) throw Error('This rehearsal requires exactly one saved test recovery code.');
  const old = state.recovery[0];
  const stored = JSON.parse(fs.readFileSync(path.join(root, 'web-demo/.keyless/trusted-enrollment-desktop.json'), 'utf8'));
  // Rehearsal-only purpose clone; never persisted as live recovery authority.
  const authority = { ...stored, purpose: 'keyless-local-recovery-v1' };
  const records = JSON.parse(fs.readFileSync(path.join(root, 'desktop/.keyless/web-browser-client.json'), 'utf8'));
  const registeredBrowser = Array.isArray(records) ? records[0] : records;
  const privateKey = c.createPrivateKey(fs.readFileSync(path.join(root, 'desktop/.keyless/desktop-private.pem')));
  const phone = c.generateKeyPairSync('ed25519');
  const candidate = { credentialId: 'SIMULATED-RECOVERED-PHONE-' + c.randomUUID(), publicKey: Buffer.from(phone.publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64') };
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-recovery-replacement-'));
  fs.writeFileSync(path.join(directory, 'trusted-phone-keys.json'), JSON.stringify({ version: 1, credentials: state.credentials, recovery: state.recovery }), { mode: 0o600 });
  const session = createRecoveryReplacementSession({ authority, privateKey, registeredBrowser, store: createRecoveryStore(directory), recoveryId: old.id, candidate,
    approveLocally: async ({ context, replacementCode }, signal) => {
      let code = await readTerminalLine('Saved TEST recovery code (input hidden): ', { signal, hidden: true });
      if (!verifyRecoveryCode(old, code)) { code = ''; throw Error('Recovery refused'); }
      console.log('\nDISPOSABLE REHEARSAL ONLY. Replacing: ' + JSON.stringify(context.oldCredentialId));
      console.log('New simulated phone: ' + JSON.stringify(context.candidate.credentialId));
      console.log('Save this replacement TEST recovery code privately:\n' + replacementCode);
      const expected = 'replace ' + context.transactionId.slice(-8);
      const answer = await readTerminalLine('After saving it, type "' + expected + '" to confirm: ', { signal });
      return { code, confirmed: answer === expected };
    } });
  // Only the replacement phone is simulated. Browser proof comes from registered Chrome.
  const phoneSignature = c.sign(null, signedBytes('phone', session.publicContext.context), phone.privateKey).toString('base64');
  const adapter = { ...session, submit: async (body, cookie, origin) => {
    const result = await session.submit({ ...body, phoneSignature }, cookie, origin);
    if (createRecoveryStore(source).snapshot().revision !== state.revision) throw Error('Source changed during rehearsal');
    console.log('PASS: replacement proof, real browser and local approval verified. Old phone removed and old code rejected in disposable copy.');
    console.log('Live trust is unchanged. The original rehearsal source is unchanged; this does not test rollback resistance.');
    return result;
  } };
  let listener;
  try { listener = await listenLoopback(() => createRecoveryReplacementServer(adapter, '')); }
  catch (error) { session.cancel(); if (error.code === 'EADDRINUSE') throw Error('Stop the Windows launcher first; port 4000 is busy.'); throw error; }
  const stop = () => { session.cancel(); void listener.close(); };
  const timer = setTimeout(stop, Math.max(1, session.publicContext.context.expiresAt - Date.now()));
  process.once('SIGINT', () => { clearTimeout(timer); stop(); });
  process.once('SIGTERM', () => { clearTimeout(timer); stop(); });
  console.log('DISPOSABLE lost-phone recovery rehearsal. Replacement phone is simulated.');
  console.log('Open http://localhost:4000/keyless-recovery-replacement in your registered Chrome profile.');
  console.log('Keep your saved test recovery code ready; enter it only at the hidden terminal prompt.');
  console.log('Disposable result: ' + directory + '\nExpires in five minutes.');
}
module.exports = { sourceDirectory };
if (require.main === module) main().catch(() => { console.error('Recovery rehearsal refused or cancelled. Check the command, saved test directory and port 4000. No live trust was changed.'); process.exitCode = 1; });
