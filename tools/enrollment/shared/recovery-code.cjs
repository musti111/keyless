'use strict';
const { randomBytes, randomUUID, createHash, timingSafeEqual } = require('node:crypto');
function validateRecord(record) {
  if (!record || Object.keys(record).sort().join(',') !== 'appId,credentialId,desktopDeviceId,hash,id,origin,publicKey,salt,version' ||
      record.version !== 1 || !/^[a-f0-9]{64}$/.test(record.salt) || !/^[a-f0-9]{64}$/.test(record.hash)) throw Error('Invalid recovery verifier');
  for (const field of ['appId', 'credentialId', 'desktopDeviceId', 'id']) {
    if (typeof record[field] !== 'string' || !record[field].trim() || record[field].length > 256) throw Error('Invalid recovery scope');
  }
  if (typeof record.publicKey !== 'string') throw Error('Invalid phone key');
  const bytes = Buffer.from(record.publicKey, 'base64');
  if (bytes.length !== 32 || bytes.toString('base64') !== record.publicKey) throw Error('Invalid phone key');
  const url = new URL(record.origin);
  if (url.origin !== record.origin || !['http:', 'https:'].includes(url.protocol)) throw Error('Invalid recovery origin');
  return Object.freeze({ version: 1, id: record.id, appId: record.appId, origin: record.origin,
    desktopDeviceId: record.desktopDeviceId, credentialId: record.credentialId, publicKey: record.publicKey,
    salt: record.salt, hash: record.hash });
}
function normalize(code) {
  if (typeof code !== 'string' || code.length > 100) throw Error('Invalid recovery code');
  const value = code.trim().toUpperCase();
  if (!/^KEYLESS-R1-(?:[A-F0-9]{8}-){5}[A-F0-9]{8}$/.test(value)) throw Error('Invalid recovery code');
  return value.slice(11).replaceAll('-', '').toLowerCase();
}
function hashCode(record, code) {
  return createHash('sha256').update(JSON.stringify({ type: 'keyless-offline-recovery-code-v1',
    id: record.id, appId: record.appId, origin: record.origin, desktopDeviceId: record.desktopDeviceId,
    credentialId: record.credentialId, publicKey: record.publicKey, salt: record.salt, code: normalize(code) })).digest('hex');
}
function generateRecoveryCode(scope) {
  const secret = randomBytes(24); // 192 bits from the OS CSPRNG; not a user-chosen password.
  let code;
  try { code = 'KEYLESS-R1-' + secret.toString('hex').toUpperCase().match(/.{8}/g).join('-'); }
  finally { secret.fill(0); }
  const base = { version: 1, id: randomUUID(), appId: scope.appId, origin: scope.origin,
    desktopDeviceId: scope.desktopDeviceId, credentialId: scope.credentialId, publicKey: scope.publicKey,
    salt: randomBytes(32).toString('hex'), hash: '0'.repeat(64) };
  validateRecord(base);
  base.hash = hashCode(base, code);
  return { code, record: validateRecord(base) };
}
function verifyRecoveryCode(record, code) {
  try {
    const clean = validateRecord(record);
    return timingSafeEqual(Buffer.from(clean.hash, 'hex'), Buffer.from(hashCode(clean, code), 'hex'));
  } catch { return false; }
}
module.exports = { generateRecoveryCode, verifyRecoveryCode, validateRecord };
