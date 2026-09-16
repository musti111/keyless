'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { generateKeyPairSync, createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { check } = require('../check-live-setup.cjs');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-readiness-test-'));
try {
  const desktopDirectory = path.join(root, 'desktop/.keyless');
  const trustDirectory = path.join(root, 'web-demo/.keyless');
  fs.mkdirSync(desktopDirectory, { recursive: true });
  fs.mkdirSync(trustDirectory, { recursive: true });
  const desktop = generateKeyPairSync('ed25519');
  const browser = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const authority = {
    version: 1, purpose: 'keyless-local-first-phone-enrollment-v1',
    appId: 'web-demo', origin: 'http://localhost:4000', desktopDeviceId: 'fixture',
    publicKey: desktop.publicKey.export({ format: 'pem', type: 'spki' }),
    publicKeyFingerprintSha256Spki: createHash('sha256').update(
      desktop.publicKey.export({ format: 'der', type: 'spki' })).digest('hex'),
  };
  const registration = { version: 1, clientId: 'fixture-browser',
    origin: authority.origin, publicKeyJwk: browser.publicKey.export({ format: 'jwk' }) };
  const authorityFile = path.join(trustDirectory, 'trusted-enrollment-desktop.json');
  const browserFile = path.join(desktopDirectory, 'web-browser-client.json');
  const trustFile = path.join(trustDirectory, 'trusted-phone-keys.json');
  const write = (file, value) => fs.writeFileSync(file, JSON.stringify(value));
  write(authorityFile, authority);
  write(browserFile, registration);
  // No private-key file exists: eligibility only validates public prerequisites.
  assert.deepEqual(check(root), { authority: 'valid', browserRegistration: 'valid',
    firstPhoneSetup: 'eligible', changed: false });
  assert.equal(fs.existsSync(trustFile), false);
  for (const content of ['', 'invalid JSON', '{"version":1,"credentials":[]}']) {
    fs.writeFileSync(trustFile, content);
    assert.equal(check(root).firstPhoneSetup, 'blocked-existing-trust');
    assert.equal(fs.readFileSync(trustFile, 'utf8'), content);
  }
  fs.unlinkSync(trustFile);
  fs.mkdirSync(trustFile);
  assert.equal(check(root).firstPhoneSetup, 'blocked-existing-trust');
  fs.rmdirSync(trustFile);
  for (const invalid of [[], [registration, registration],
    { ...registration, origin: 'http://127.0.0.1:4000' },
    { ...registration, publicKeyJwk: browser.privateKey.export({ format: 'jwk' }) },
    { ...registration, publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'bad', y: 'bad' } }]) {
    write(browserFile, invalid);
    assert.throws(() => check(root));
    assert.equal(fs.existsSync(trustFile), false);
  }
  write(browserFile, registration);
  write(authorityFile, { ...authority, publicKeyFingerprintSha256Spki: '0'.repeat(64) });
  assert.throws(() => check(root));
  write(authorityFile, authority);
  const before = fs.readFileSync(authorityFile, 'utf8');
  const result = spawnSync(process.execPath,
    [path.join(__dirname, '../enroll-first-phone.cjs'), root, '--live'], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /dedicated local terminal/);
  assert.equal(fs.readFileSync(authorityFile, 'utf8'), before);
  assert.equal(fs.existsSync(trustFile), false);
  console.log('PASS: public-only eligibility; occupied trust preserved; invalid authority/browser refused; unattended live launch refused.');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
