'use strict';
// Fixture client storage only. The caller supplies an independently approved
// ticket; this module cannot authorize a semantic trust change.
const fs = require('node:fs'), path = require('node:path');
const p = require('./protocol.cjs');
function stagedStore(directory, scope, client) {
  if (!path.isAbsolute(directory) || !scope.startsWith('fixture:')) throw Error('Fixture required');
  const filename = path.join(directory, 'trusted-phone-keys.json');
  const staged = path.join(directory, '.anchor-next');
  const lock = path.join(directory, '.anchor-lock');
  function read(file) {
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1048576) throw Error('Invalid trust file');
    return fs.readFileSync(file);
  }
  async function locked(fn) {
    const fd = fs.openSync(lock, 'wx', 0o600);
    try { return await fn(); }
    finally { fs.closeSync(fd); fs.unlinkSync(lock); }
  }
  async function resumeInside() {
    const state = await client.call('read', { scope });
    if (state.phase === 'active') {
      if (p.hash(read(filename)) !== state.revision) throw Error('Restored or changed trust refused');
      return state;
    }
    if (state.phase !== 'pending') throw Error('Unknown authority state');
    if (p.hash(read(filename)) !== state.nextRevision) {
      if (p.hash(read(staged)) !== state.nextRevision) throw Error('Approved staged data unavailable');
      fs.renameSync(staged, filename);
    }
    return client.call('finish', { scope, transactionId: state.transactionId, installedRevision: p.hash(read(filename)) });
  }
  return {
    async accepts() { try { return await client.accepts(scope, read(filename)); } catch { return false; } },
    resume: () => locked(resumeInside),
    install(ticket, bytes, checkpoint = () => {}) {
      return locked(async () => {
        if (!Buffer.isBuffer(bytes) || bytes.length > 1048576) throw Error('Invalid staged bytes');
        // Ticket signature is checked by the authority, not trusted from this parse.
        const transition = JSON.parse(ticket.payload);
        if (transition.scope !== scope || transition.nextRevision !== p.hash(bytes)) throw Error('Wrong staged document');
        const state = await client.call('read', { scope });
        if (state.phase !== 'active' || p.hash(read(filename)) !== state.revision || transition.revision !== state.revision || transition.generation !== state.generation) throw Error('Stale trust');
        const fd = fs.openSync(staged, 'wx', 0o600);
        try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        await checkpoint('staged');
        await client.call('prepare', { scope, ticket });
        await checkpoint('prepared');
        if (p.hash(read(staged)) !== transition.nextRevision) throw Error('Staged bytes changed');
        fs.renameSync(staged, filename);
        await checkpoint('installed');
        return resumeInside();
      });
    }
  };
}
module.exports = { stagedStore };
