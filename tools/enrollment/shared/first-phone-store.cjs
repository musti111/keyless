'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

// Supply a protected local configuration directory, never a request/DB path.
// This adapter is only for EnrollmentVerifier.persist after all proofs pass.
// Any existing target (including malformed files and symlinks) blocks enrollment.
function createFirstPhoneStore(directory) {
  if (!path.isAbsolute(directory)) throw Error('Absolute local trust directory required');
  const parent = fs.lstatSync(directory);
  if (!parent.isDirectory() || parent.isSymbolicLink()) throw Error('Local trust directory required');
  const filename = path.join(directory, 'trusted-phone-keys.json');
  function hasIdentity() {
    try { fs.lstatSync(filename); return true; }
    catch (error) { if (error.code === 'ENOENT') return false; throw error; }
  }
  function persist(candidate) {
    const credentialId = candidate?.credentialId;
    const publicKey = candidate?.publicKey;
    if (typeof credentialId !== 'string' || !credentialId.trim() || credentialId.length > 256 ||
        typeof publicKey !== 'string') throw Error('Invalid verified phone identity');
    const bytes = Buffer.from(publicKey, 'base64');
    if (bytes.length !== 32 || bytes.toString('base64') !== publicKey) throw Error('Invalid phone public key');
    if (hasIdentity()) throw Error('First-phone trust already exists');
    // Explicit projection prevents extra fields (including secrets) being serialized.
    const content = JSON.stringify({ version: 1, credentials: [{ credentialId, publicKey }] }, null, 2) + '\n';
    const temporary = path.join(directory, '.first-phone-' + randomUUID() + '.tmp');
    let descriptor;
    try {
      descriptor = fs.openSync(temporary, 'wx', 0o600);
      fs.writeFileSync(descriptor, content, 'utf8');
      fs.fsyncSync(descriptor);
      fs.closeSync(descriptor);
      descriptor = undefined;
      // Unlike rename, link fails if ANY target already exists. Competing processes
      // cannot replace one another's pin, and readers never see a partial JSON file.
      fs.linkSync(temporary, filename);
    } finally {
      if (descriptor !== undefined) fs.closeSync(descriptor);
      // Once linked, a cleanup failure must not falsely report enrollment failure.
      try { fs.unlinkSync(temporary); } catch { /* May leave a public-only temporary file. */ }
    }
  }
  return { hasIdentity, persist };
}
module.exports = { createFirstPhoneStore };
