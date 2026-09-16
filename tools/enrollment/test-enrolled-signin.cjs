'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const { createAdditionalPhoneStore } = require('./shared/additional-phone-store.cjs');

function validateDirectory(value, temporaryRoot = os.tmpdir()) {
  const directory = path.resolve(value);
  if (path.dirname(directory).toLowerCase() !== path.resolve(temporaryRoot).toLowerCase() ||
      !/^keyless-real-browser-test-[a-zA-Z0-9]+$/.test(path.basename(directory))) {
    throw Error('Use the disposable directory printed by rehearse-real-browser.cjs.');
  }
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw Error('Regular rehearsal directory required.');
  const state = createAdditionalPhoneStore(directory).snapshot();
  if (state.credentials.length !== 1) throw Error('Exactly one enrolled test phone is required.');
  return directory;
}

function main() {
  if (process.platform !== 'win32' || process.argv.length !== 3 || !process.stdin.isTTY || !process.stdout.isTTY) {
    throw Error('Run in a Windows terminal: node tools/enrollment/test-enrolled-signin.cjs DISPOSABLE_DIRECTORY');
  }
  const directory = validateDirectory(process.argv[2]);
  const root = path.resolve(__dirname, '../..');
  console.log('FIRST-PHONE SIGN-IN TEST: Web Demo will use only the phone pin saved by the rehearsal.');
  console.log('The ordinary trust file stays unchanged. Backend and desktop use their existing configuration.');
  console.log('This test creates ordinary authentication records in the existing backend.');
  console.log('Open http://localhost:4000, sign in, refresh the page, then choose Finished — sign out.');
  console.log('When done, press Ctrl+C, then restart your usual Windows launcher.');
  const child = spawn(process.execPath, [path.join(root, 'scripts/start-keyless.cjs')], {
    cwd: root, windowsHide: true, stdio: 'inherit',
    env: { ...process.env, KEYLESS_ISOLATED_SIGNIN_TEST: '1', KEYLESS_TEST_PHONE_TRUST_DIRECTORY: directory },
  });
  // The launcher owns its service processes and handles Ctrl+C on the inherited console.
  process.on('SIGINT', () => {});
  child.once('error', error => { console.error(error.message); process.exitCode = 1; });
  child.once('exit', code => { process.exitCode = code ?? 1; });
}
if (require.main === module) {
  try { main(); } catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { validateDirectory };
