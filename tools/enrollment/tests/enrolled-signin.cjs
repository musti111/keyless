'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { validateDirectory } = require('../test-enrolled-signin.cjs');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'keyless-signin-validator-'));
const directory = path.join(root, 'keyless-real-browser-test-fixture');
fs.mkdirSync(directory);
const filename = path.join(directory, 'trusted-phone-keys.json');
try {
  assert.throws(() => validateDirectory(directory, root));
  const credentials = [{ credentialId: 'fixture', publicKey: Buffer.alloc(32, 1).toString('base64') }];
  const content = JSON.stringify({ version: 1, credentials });
  fs.writeFileSync(filename, content);
  assert.equal(validateDirectory(directory, root), directory);
  assert.equal(fs.readFileSync(filename, 'utf8'), content);
  assert.throws(() => validateDirectory(root, root));
  assert.throws(() => validateDirectory(path.join(root, '../keyless-real-browser-test-fixture'), root));
  fs.writeFileSync(filename, JSON.stringify({ version: 1, credentials: [...credentials,
    { credentialId: 'second', publicKey: Buffer.alloc(32, 2).toString('base64') }] }));
  assert.throws(() => validateDirectory(directory, root), /Exactly one/);
  fs.writeFileSync(filename, '{}');
  assert.throws(() => validateDirectory(directory, root));
  console.log('PASS: sign-in test accepts one enrolled rehearsal pin, refuses unrelated paths and invalid/multiple pins, and does not write trust.');
} finally { fs.rmSync(root, { recursive: true, force: true }); }
