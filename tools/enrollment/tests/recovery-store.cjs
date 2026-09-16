'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const { spawn } = require('node:child_process');
const { generateRecoveryCode, verifyRecoveryCode } = require('../shared/recovery-code.cjs');
const { createRecoveryStore } = require('../shared/recovery-store.cjs');
const phone = n => ({ credentialId: 'phone-' + n, publicKey: Buffer.alloc(32, n).toString('base64') });
const scope = n => ({ ...phone(n), appId: 'web-demo', origin: 'http://localhost:4000', desktopDeviceId: 'fixture-pc' });
function make() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-recovery-store-'));
  const filename = path.join(directory, 'trusted-phone-keys.json');
  fs.writeFileSync(filename, JSON.stringify({ version: 1, credentials: [phone(1), phone(2)] }));
  return { directory, filename, store: createRecoveryStore(directory) };
}
if (process.argv[2] === 'worker') {
  try {
    const fixture = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
    createRecoveryStore(fixture.directory).replace({ ...fixture.input,
      candidate: phone(Number(process.argv[4])), replacementRecord: generateRecoveryCode(scope(Number(process.argv[4]))).record }, fixture.revision);
  } catch { process.exitCode = 2; }
} else (async () => {
  const draft = generateRecoveryCode(scope(1));
  assert.match(draft.code, /^KEYLESS-R1-(?:[A-F0-9]{8}-){5}[A-F0-9]{8}$/);
  assert(verifyRecoveryCode(draft.record, draft.code));
  assert(verifyRecoveryCode(draft.record, draft.code.toLowerCase()));
  for (const code of ['', 'wrong', draft.code.slice(0, -1), draft.code + '0']) assert(!verifyRecoveryCode(draft.record, code));
  for (const field of ['appId', 'desktopDeviceId', 'credentialId', 'origin', 'id', 'salt', 'publicKey']) {
    assert(!verifyRecoveryCode({ ...draft.record, [field]: field === 'origin' ? 'http://other.test' : 'changed' }, draft.code));
  }
  let f = make(); let revision = f.store.snapshot().revision;
  f.store.enable(draft.record, revision);
  assert(!fs.readFileSync(f.filename, 'utf8').includes(draft.code));
  assert.deepEqual(f.store.snapshot().credentials, [phone(1), phone(2)]);
  const saved = fs.readFileSync(f.filename, 'utf8');
  assert.throws(() => f.store.enable(draft.record, revision), /Trust changed/);
  revision = f.store.snapshot().revision;
  const replacement = generateRecoveryCode(scope(3));
  const input = { recoveryId: draft.record.id, code: draft.code, candidate: phone(3), replacementRecord: replacement.record };
  assert.throws(() => f.store.replace({ ...input, code: 'wrong' }, revision));
  assert.throws(() => f.store.replace({ ...input, candidate: phone(2) }, revision));
  assert.equal(fs.readFileSync(f.filename, 'utf8'), saved);
  f.store.replace(input, revision);
  assert.deepEqual(f.store.snapshot().credentials, [phone(3), phone(2)]);
  assert.equal(f.store.snapshot().recovery[0].id, replacement.record.id);
  assert.throws(() => f.store.replace(input, f.store.snapshot().revision));
  assert(verifyRecoveryCode(f.store.snapshot().recovery[0], replacement.code));
  console.log('PASS: random scoped recovery codes stored only as verifiers; wrong/stale/duplicate attempts preserve trust; replacement preserves other phones and consumes old code atomically.');
  f = make(); f.store.enable(draft.record, f.store.snapshot().revision); revision = f.store.snapshot().revision;
  const before = fs.readFileSync(f.filename, 'utf8');
  fs.writeFileSync(path.join(f.directory, '.phone-trust-update.lock'), 'other owner');
  assert.throws(() => f.store.replace(input, revision));
  assert.equal(fs.readFileSync(f.filename, 'utf8'), before);
  assert.equal(fs.readFileSync(path.join(f.directory, '.phone-trust-update.lock'), 'utf8'), 'other owner');
  f = make(); f.store.enable(draft.record, f.store.snapshot().revision); revision = f.store.snapshot().revision;
  const fixtureFile = path.join(f.directory, 'test-fixture.json');
  fs.writeFileSync(fixtureFile, JSON.stringify({ directory: f.directory, revision, input })); // Generated test code only.
  const results = await Promise.all([3,4,5,6,7,8].map(n => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [__filename, 'worker', fixtureFile, String(n)], { stdio: 'ignore', windowsHide: true });
    child.once('error', reject); child.once('exit', resolve);
  })));
  assert.equal(results.filter(code => code === 0).length, 1);
  assert(results.every(code => code === 0 || code === 2));
  assert.equal(f.store.snapshot().credentials.length, 2);
  assert.deepEqual(f.store.snapshot().credentials[1], phone(2));
  assert(!f.store.snapshot().recovery.some(record => record.id === draft.record.id));
  console.log('PASS: an existing writer lock is preserved; six competing recovery processes consume the code exactly once.');
  f = make(); f.store.enable(draft.record, f.store.snapshot().revision); revision = f.store.snapshot().revision;
  const original = fs.readFileSync(f.filename, 'utf8'), rename = fs.renameSync;
  try {
    fs.renameSync = () => { throw Error('Injected commit failure'); };
    assert.throws(() => f.store.replace(input, revision), /Injected commit failure/);
  } finally { fs.renameSync = rename; }
  assert.equal(fs.readFileSync(f.filename, 'utf8'), original);
  assert(verifyRecoveryCode(f.store.snapshot().recovery[0], draft.code));
  assert.deepEqual(fs.readdirSync(f.directory), ['trusted-phone-keys.json']);
  assert.equal(f.store.replace(input, revision).status, 'phone-recovered');
  console.log('PASS: failure before the atomic commit preserves both old trust and code; clean retry succeeds.');
  console.log('Scope: storage primitive and generated fixtures only; no recovery authorization route or live trust modified.');
})().catch(error => { console.error(error); process.exitCode = 1; });
