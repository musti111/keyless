'use strict';
const fs = require('node:fs'), path = require('node:path');
const { createHash, randomUUID } = require('node:crypto');
const { validateRecord, verifyRecoveryCode } = require('./recovery-code.cjs');
// Persistence primitive, not authorization. Call only after operation-specific
// proofs and local approval. Trust and recovery metadata commit in ONE rename.
function createRecoveryStore(directory) {
  if (!path.isAbsolute(directory)) throw Error('Absolute protected directory required');
  const filename = path.join(directory, 'trusted-phone-keys.json');
  const lock = path.join(directory, '.phone-trust-update.lock');
  const digest = bytes => createHash('sha256').update(bytes).digest('hex');
  function validatePhone(value) {
    if (!value || typeof value.credentialId !== 'string' || !value.credentialId.trim() || value.credentialId.length > 256 || typeof value.publicKey !== 'string') throw Error('Invalid phone');
    const bytes = Buffer.from(value.publicKey, 'base64');
    if (bytes.length !== 32 || bytes.toString('base64') !== value.publicKey) throw Error('Invalid phone key');
    return { credentialId: value.credentialId, publicKey: value.publicKey };
  }
  function read() {
    const parent = fs.lstatSync(directory), stat = fs.lstatSync(filename);
    if (!parent.isDirectory() || parent.isSymbolicLink() || !stat.isFile() || stat.isSymbolicLink() || stat.size > 1048576) throw Error('Regular protected trust required');
    const bytes = fs.readFileSync(filename), document = JSON.parse(bytes.toString('utf8'));
    if (!document || document.version !== 1 || !Array.isArray(document.credentials) || !document.credentials.length ||
        !['credentials,version', 'credentials,recovery,version'].includes(Object.keys(document).sort().join(','))) throw Error('Invalid trust document');
    const ids = new Set(), keys = new Set();
    const credentials = document.credentials.map(entry => {
      if (Object.keys(entry).sort().join(',') !== 'credentialId,publicKey') throw Error('Unsupported phone entry');
      const clean = validatePhone(entry);
      if (ids.has(clean.credentialId) || keys.has(clean.publicKey)) throw Error('Duplicate phone');
      ids.add(clean.credentialId); keys.add(clean.publicKey); return Object.freeze(clean);
    });
    if (document.recovery !== undefined && !Array.isArray(document.recovery)) throw Error('Invalid recovery metadata');
    const seen = new Set();
    const recovery = (document.recovery || []).map(value => {
      const record = validateRecord(value);
      if (seen.has(record.credentialId) || !credentials.some(phone => phone.credentialId === record.credentialId && phone.publicKey === record.publicKey)) throw Error('Recovery must match a trusted phone');
      seen.add(record.credentialId); return record;
    });
    return { revision: digest(bytes), credentials: Object.freeze(credentials), recovery: Object.freeze(recovery) };
  }
  function update(expectedRevision, change) {
    if (!/^[a-f0-9]{64}$/.test(expectedRevision)) throw Error('Approved trust revision required');
    read();
    const fd = fs.openSync(lock, 'wx', 0o600);
    let temporary;
    try {
      const current = read();
      if (current.revision !== expectedRevision) throw Error('Trust changed; fresh approval required');
      const next = change(current);
      const bytes = Buffer.from(JSON.stringify({ version: 1, credentials: next.credentials, recovery: next.recovery }, null, 2) + '\n');
      temporary = path.join(directory, '.phone-recovery-' + randomUUID() + '.tmp');
      const output = fs.openSync(temporary, 'wx', 0o600);
      try { fs.writeFileSync(output, bytes); fs.fsyncSync(output); } finally { fs.closeSync(output); }
      if (read().revision !== expectedRevision) throw Error('Trust changed during approval');
      fs.renameSync(temporary, filename); temporary = undefined;
      return { status: next.status, credentialId: next.credentialId, revision: digest(bytes) };
    } finally {
      if (temporary) try { fs.unlinkSync(temporary); } catch {}
      // Cleanup must not turn a committed replacement into a reported failure.
      try { fs.closeSync(fd); } catch {}
      try { fs.unlinkSync(lock); } catch {}
    }
  }
  function enable(record, revision) {
    const clean = validateRecord(record);
    return update(revision, state => {
      if (!state.credentials.some(phone => phone.credentialId === clean.credentialId && phone.publicKey === clean.publicKey)) throw Error('Trusted phone required');
      return { credentials: state.credentials, recovery: [...state.recovery.filter(item => item.credentialId !== clean.credentialId), clean], status: 'recovery-enabled', credentialId: clean.credentialId };
    });
  }
  function replace({ recoveryId, code, candidate, replacementRecord }, revision) {
    const clean = validatePhone(candidate), nextRecord = validateRecord(replacementRecord);
    return update(revision, state => {
      const old = state.recovery.find(item => item.id === recoveryId);
      if (!old || !verifyRecoveryCode(old, code)) throw Error('Recovery refused');
      if (state.credentials.some(phone => phone.credentialId === clean.credentialId || phone.publicKey === clean.publicKey)) throw Error('New phone identity required');
      if (nextRecord.credentialId !== clean.credentialId || nextRecord.publicKey !== clean.publicKey || nextRecord.id === old.id ||
          ['appId', 'origin', 'desktopDeviceId'].some(field => nextRecord[field] !== old[field])) throw Error('Replacement recovery scope mismatch');
      return { credentials: state.credentials.map(phone => phone.credentialId === old.credentialId ? clean : phone),
        recovery: [...state.recovery.filter(item => item.id !== old.id), nextRecord], status: 'phone-recovered', credentialId: clean.credentialId };
    });
  }
  return { snapshot: () => Object.freeze(read()), enable, replace };
}
module.exports = { createRecoveryStore };
