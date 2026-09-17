'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { spawn } = require('node:child_process');
const { createRecoveryStore } = require('../shared/recovery-store.cjs');
const { createAdditionalPhoneStore } = require('../shared/additional-phone-store.cjs');
const { generateRecoveryCode, verifyRecoveryCode } = require('../shared/recovery-code.cjs');
const phone = n => ({ credentialId: 'fixture-' + n, publicKey: Buffer.alloc(32, n).toString('base64') });
const scope = p => ({ ...p, appId: 'test-app', origin: 'http://localhost:4000', desktopDeviceId: 'test-desktop' });
function fixture() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-store-interop-'));
  const file = path.join(directory, 'trusted-phone-keys.json');
  const first = generateRecoveryCode(scope(phone(1))), second = generateRecoveryCode(scope(phone(2)));
  fs.writeFileSync(file, JSON.stringify({ version: 1, credentials: [phone(1), phone(2)], recovery: [first.record, second.record] }));
  return { directory, file, first, second, store: createRecoveryStore(directory), add: createAdditionalPhoneStore(directory) };
}
if (process.argv[2] === 'worker') {
  let data = '';
  process.stdin.on('data', chunk => { data += chunk; });
  process.stdin.on('end', () => {
    try {
      const input = JSON.parse(data), store = createRecoveryStore(input.directory);
      if (input.kind === 'add') createAdditionalPhoneStore(input.directory).append(phone(3), input.revision);
      else store.replace(input.replacement, input.revision);
      process.exitCode = 0;
    } catch { process.exitCode = 2; }
  });
} else (async () => {
  let f = fixture(), before = f.store.snapshot();
  f.add.append(phone(3), before.revision);
  assert.deepEqual(f.store.snapshot().recovery, before.recovery);
  assert(verifyRecoveryCode(f.store.snapshot().recovery[0], f.first.code));
  const rotated = generateRecoveryCode(scope(phone(4)));
  assert.throws(() => f.store.replace({ recoveryId: f.first.record.id, code: f.first.code, candidate: phone(4), replacementRecord: rotated.record }, before.revision));
  f.store.replace({ recoveryId: f.first.record.id, code: f.first.code, candidate: phone(4), replacementRecord: rotated.record }, f.store.snapshot().revision);
  f.add.append(phone(5), f.add.snapshot().revision);
  assert.deepEqual(f.store.snapshot().credentials, [phone(4), phone(2), phone(3), phone(5)]);
  assert.deepEqual(f.store.snapshot().recovery, [f.second.record, rotated.record]);
  assert(!f.store.snapshot().recovery.some(r => verifyRecoveryCode(r, f.first.code)));
  f = fixture(); before = f.store.snapshot();
  const duplicate = { ...generateRecoveryCode(scope(phone(4))).record, id: f.second.record.id };
  assert.throws(() => f.store.replace({ recoveryId: f.first.record.id, code: f.first.code, candidate: phone(4), replacementRecord: duplicate }, before.revision));
  assert.throws(() => f.store.enable({ ...f.first.record, id: f.second.record.id }, before.revision));
  assert.equal(f.store.snapshot().revision, before.revision);
  const corrupt = JSON.parse(fs.readFileSync(f.file)); corrupt.recovery[1].id = corrupt.recovery[0].id;
  fs.writeFileSync(f.file, JSON.stringify(corrupt)); assert.throws(() => f.add.snapshot());
  const unchanged = fs.readFileSync(f.file, 'utf8'); assert.throws(() => f.add.append(phone(3), before.revision)); assert.equal(fs.readFileSync(f.file, 'utf8'), unchanged);
  f = fixture(); before = f.store.snapshot();
  const next = generateRecoveryCode(scope(phone(4)));
  const replacement = { recoveryId: f.first.record.id, code: f.first.code, candidate: phone(4), replacementRecord: next.record };
  const jobs = Array.from({ length: 6 }, (_, i) => ({ kind: i % 2 ? 'add' : 'replace', directory: f.directory, revision: before.revision, replacement }));
  const results = await Promise.all(jobs.map(job => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [__filename, 'worker'], { stdio: ['pipe', 'ignore', 'ignore'] });
    child.on('error', reject); child.on('exit', code => resolve({ code, kind: job.kind })); child.stdin.end(JSON.stringify(job));
  })));
  assert.equal(results.filter(r => r.code === 0).length, 1);
  assert(results.every(r => r.code === 0 || r.code === 2));
  const winner = results.find(r => r.code === 0).kind, after = f.store.snapshot();
  assert.deepEqual(after.credentials, winner === 'add' ? [phone(1), phone(2), phone(3)] : [phone(4), phone(2)]);
  assert.deepEqual(after.recovery, winner === 'add' ? before.recovery : [f.second.record, next.record]);
  console.log('PASS: add/recover/add preserves recovery settings; duplicate recovery IDs fail closed; six mixed writers commit exactly one approved revision.');
})().catch(error => { console.error(error); process.exitCode = 1; });
