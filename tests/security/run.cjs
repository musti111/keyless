const path = require('node:path');
const { spawnSync } = require('node:child_process');
if (Number(process.versions.node.split('.')[0]) < 24) {
  console.error('Use Node.js 24 or later for this suite (built-in SQLite and TypeScript stripping).');
  process.exit(1);
}
if (process.argv[2]) process.env.KEYLESS_TEST_ROOT = path.resolve(process.argv[2]);
const cases = [
  ['enrollment.cjs'],
  ['bootstrap-expiry.cjs'],
  ['bootstrap-attempt-limit.cjs'],
  ['browser-key-creation.cjs'],
  ['browser-auth.cjs'],
  ['browser-auth.cjs', '--tampering'],
  ['browser-auth.cjs', '--invalid-browser-auth'],
  ['browser-auth.cjs', '--expiry-context'],
  ['phone-approval.cjs'],
  ['phone-approval.cjs', '--browser-redemption'],
  ['approval-migration.cjs'],
];
let failures = 0;
for (const [file, ...args] of cases) {
  console.log('\nRunning ' + [file, ...args].join(' '));
  const result = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', path.join(__dirname, file), ...args], {
    stdio: 'inherit', timeout: 30000, windowsHide: true,
  });
  if (result.error || result.status !== 0) { failures++; console.error(result.error?.message || 'Failed: ' + file); }
}
console.log('\n' + (cases.length - failures) + '/' + cases.length + ' test groups passed.');
process.exitCode = failures ? 1 : 0;
