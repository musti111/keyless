'use strict';
// Disposable service prototype. Explicit fixture provisioning only; no live keys.
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const { createPublicKey } = require('node:crypto');
const p = require('./protocol.cjs');
function edKey(key) { const result = createPublicKey(key); if (result.asymmetricKeyType !== 'ed25519') throw Error('Ed25519 required'); return result; }
function recoveryFingerprint(key) { return p.hash(edKey(key).export({ type: 'spki', format: 'der' })); }
function initializeFixture(filename, { audience, scope, clientId, clientKey, issuerKey, revision, recoveryPolicy = null }) {
  if (!scope.startsWith('fixture:') || !audience.startsWith('fixture:')) throw Error('Disposable scope required');
  p.id(scope); p.id(audience); p.id(clientId); p.revision(revision);
  edKey(clientKey); edKey(issuerKey);
  const fd = fs.openSync(filename, 'wx', 0o600); fs.closeSync(fd);
  const db = new DatabaseSync(filename);
  try {
    db.exec(`PRAGMA synchronous=FULL; BEGIN IMMEDIATE;
      CREATE TABLE settings (audience TEXT NOT NULL);
      CREATE TABLE anchors (scope TEXT PRIMARY KEY, client TEXT NOT NULL, clientKey TEXT NOT NULL, issuerKey TEXT NOT NULL, state TEXT NOT NULL, policy TEXT);
      CREATE TABLE nonces (client TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(client,nonce));
      CREATE TABLE revisions (scope TEXT NOT NULL, revision TEXT NOT NULL, PRIMARY KEY(scope,revision));
      CREATE TABLE transactions (scope TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY(scope,id));
      CREATE TABLE recovery_keys (scope TEXT NOT NULL, fingerprint TEXT NOT NULL, PRIMARY KEY(scope,fingerprint));
      PRAGMA user_version=2;`);
    db.prepare('INSERT INTO settings VALUES (?)').run(audience);
    if (recoveryPolicy && p.hash(recoveryPolicy.document) !== revision) throw Error('Wrong initial policy');
    db.prepare('INSERT INTO anchors VALUES (?,?,?,?,?,?)').run(scope, clientId, clientKey, issuerKey, JSON.stringify({ scope, phase: 'active', generation: 0, revision, transactionId: null }), recoveryPolicy ? JSON.stringify(recoveryPolicy) : null);
    db.prepare('INSERT INTO revisions VALUES (?,?)').run(scope, revision);
    if (recoveryPolicy?.recoveryPublicKey) db.prepare('INSERT INTO recovery_keys VALUES (?,?)').run(scope, recoveryFingerprint(recoveryPolicy.recoveryPublicKey));
    db.exec('COMMIT');
  } finally { db.close(); }
}
function openAuthority(filename, signingKey) {
  // Missing DB cannot silently recreate an authority from restored client data.
  if (!fs.lstatSync(filename).isFile()) throw Error('Existing authority required');
  const db = new DatabaseSync(filename, { timeout: 2000 });
  if (db.prepare('PRAGMA user_version').get().user_version !== 2) { db.close(); throw Error('Unsupported authority history schema; automatic migration refused'); }
  db.exec('PRAGMA synchronous=FULL');
  const settings = db.prepare('SELECT audience FROM settings').all();
  if (settings.length !== 1 || !settings[0].audience.startsWith('fixture:')) { db.close(); throw Error('Fixture authority required'); }
  const audience = settings[0].audience;
  function handle(envelope) {
    // Routing hints are untrusted until the signature is verified.
    p.exact(envelope, 'payload,signature');
    if (typeof envelope.payload !== 'string' || Buffer.byteLength(envelope.payload) > 12000) throw Error('Invalid envelope');
    const hint = JSON.parse(envelope.payload);
    p.id(hint?.args?.scope); p.id(hint.clientId);
    db.exec('BEGIN IMMEDIATE');
    let result;
    try {
      const row = db.prepare('SELECT * FROM anchors WHERE scope=? AND client=?').get(hint.args.scope, hint.clientId);
      if (!row) throw Error('Unknown scope');
      const message = p.unseal(envelope, row.clientKey), now = Date.now();
      p.exact(message, 'type,audience,clientId,action,args,issuedAt,nonce');
      if (message.type !== 'keyless-anchor-request-test-v1' || message.audience !== audience ||
          !Number.isSafeInteger(message.issuedAt) || Math.abs(now - message.issuedAt) > 30000) throw Error('Expired request');
      p.revision(message.nonce);
      db.prepare('DELETE FROM nonces WHERE expires < ?').run(now);
      db.prepare('INSERT INTO nonces VALUES (?,?,?)').run(message.clientId, message.nonce, message.issuedAt + 30000);
      let state = JSON.parse(row.state);
      if (message.action === 'read') {
        p.exact(message.args, 'scope');
      } else if (message.action === 'receipt') {
        p.exact(message.args, 'scope,transactionId,challenge');
        p.id(message.args.transactionId); p.revision(message.args.challenge);
        if (!row.policy || state.phase !== 'active' || state.generation < 1 || state.transactionId !== message.args.transactionId) throw Error('Operation not completed');
      } else if (['prepare-recovery','prepare-revocation','prepare-setup','prepare-add-phone'].includes(message.action)) {
        p.exact(message.args, 'scope,bundle');
        if (!row.policy) throw Error('Independent recovery policy required');
        const bundleHash = p.hash(JSON.stringify({ action: message.action, bundle: message.args.bundle }));
        if (state.phase === 'pending' && state.bundleHash === bundleHash) {
          // Retry is bound to the already validated complete proof bundle.
        } else {
          if (!Number.isSafeInteger(state.generation) || state.generation < 0 || state.generation >= Number.MAX_SAFE_INTEGER) throw Error('Generation exhausted');
          const verifyOperation = {
            'prepare-recovery': () => require('./recovery-verifier.cjs').verifyRecovery,
            'prepare-revocation': () => require('./revocation-verifier.cjs').verifyRevocation,
            'prepare-setup': () => require('./lifecycle-verifier.cjs').verifySetup,
            'prepare-add-phone': () => require('./lifecycle-verifier.cjs').verifyAddition
          }[message.action]();
          const verified = verifyOperation(JSON.parse(row.policy), state, audience, message.args.bundle);
          if (message.action === 'prepare-setup' || message.action === 'prepare-recovery') {
            // Reserve atomically at prepare, retaining all previous keys permanently.
            db.prepare('INSERT INTO recovery_keys VALUES (?,?)').run(row.scope, recoveryFingerprint(verified.nextPolicy.recoveryPublicKey));
          }
          const nextRevision = p.hash(verified.nextDocument);
          db.prepare('INSERT INTO revisions VALUES (?,?)').run(row.scope, nextRevision);
          db.prepare('INSERT INTO transactions VALUES (?,?)').run(row.scope, verified.transactionId);
          state = { ...state, phase: 'pending', transactionId: verified.transactionId, nextRevision, bundleHash, nextPolicy: verified.nextPolicy };
        }
      } else if (message.action === 'prepare') {
        if (row.policy) throw Error('Ticket bypass disabled for proof-verifying scopes');
        p.exact(message.args, 'scope,ticket');
        const ticket = p.unseal(message.args.ticket, row.issuerKey);
        p.exact(ticket, 'type,audience,scope,clientId,generation,revision,nextRevision,transactionId,expiresAt');
        p.revision(ticket.revision); p.revision(ticket.nextRevision); p.id(ticket.transactionId);
        if (ticket.type !== 'keyless-anchor-transition-test-v1' || ticket.audience !== audience || ticket.scope !== row.scope || ticket.clientId !== row.client ||
            !Number.isSafeInteger(ticket.expiresAt) || ticket.expiresAt <= now || ticket.expiresAt > now + 300000 ||
            !Number.isSafeInteger(ticket.generation) || ticket.generation < 0 || ticket.generation >= Number.MAX_SAFE_INTEGER) throw Error('Invalid approval ticket');
        const ticketHash = p.hash(message.args.ticket.payload);
        if (state.phase === 'pending' && state.ticketHash === ticketHash) {
          // A lost prepare response is retried with a fresh request nonce.
        } else {
          if (state.phase !== 'active' || state.generation !== ticket.generation || state.revision !== ticket.revision) throw Error('Stale transition');
          db.prepare('INSERT INTO revisions VALUES (?,?)').run(row.scope, ticket.nextRevision);
          db.prepare('INSERT INTO transactions VALUES (?,?)').run(row.scope, ticket.transactionId);
          state = { ...state, phase: 'pending', transactionId: ticket.transactionId, nextRevision: ticket.nextRevision, ticketHash };
        }
      } else if (message.action === 'finish') {
        p.exact(message.args, 'scope,transactionId,installedRevision');
        p.id(message.args.transactionId); p.revision(message.args.installedRevision);
        if (state.transactionId !== message.args.transactionId) throw Error('Different transition');
        if (state.phase === 'active' && state.revision === message.args.installedRevision) {
          // Lost finish reply is safe to retry; no generation increment.
        } else {
          if (state.phase !== 'pending' || state.nextRevision !== message.args.installedRevision) throw Error('Different installed revision');
          if (state.nextPolicy) db.prepare('UPDATE anchors SET policy=? WHERE scope=?').run(JSON.stringify(state.nextPolicy), row.scope);
          state = { scope: state.scope, phase: 'active', generation: state.generation + 1, revision: state.nextRevision, transactionId: state.transactionId };
        }
      } else throw Error('Unknown action');
      db.prepare('UPDATE anchors SET state=? WHERE scope=?').run(JSON.stringify(state), row.scope);
      const publicState = { ...state }; delete publicState.nextPolicy;
      result = p.seal({ type: 'keyless-anchor-response-test-v1', requestHash: p.hash(envelope.payload), issuedAt: Date.now(), state: publicState }, signingKey);
      db.exec('COMMIT');
    } catch (error) { if (db.isTransaction) db.exec('ROLLBACK'); throw error; }
    return result;
  }
  function authorizePhone(scope, publicKey) {
    p.id(scope);
    if(typeof publicKey!=='string'||Buffer.from(publicKey,'base64').length!==32||Buffer.from(publicKey,'base64').toString('base64')!==publicKey)throw Error('Invalid phone key');
    // One SQLite read obtains state and policy together. Never uses a caller's
    // restored trust file, cached state or the diagnostic allowlist.
    const row=db.prepare('SELECT state,policy FROM anchors WHERE scope=?').get(scope);
    if(!row||typeof row.policy!=='string')throw Error('Missing account policy');
    const state=JSON.parse(row.state),policy=JSON.parse(row.policy);
    if(state.scope!==scope||state.phase!=='active'||!Number.isSafeInteger(state.generation)||state.generation<0||typeof policy.document!=='string'||Buffer.byteLength(policy.document)>1048576||p.hash(policy.document)!==state.revision)throw Error('Account trust unavailable');
    p.revision(state.revision);
    const doc=JSON.parse(policy.document);
    if(doc.version!==1||!Array.isArray(doc.credentials)||(doc.revoked!==undefined&&!Array.isArray(doc.revoked)))throw Error('Malformed trust');
    const valid=record=>record&&typeof record.credentialId==='string'&&record.credentialId.length>0&&typeof record.publicKey==='string'&&Buffer.from(record.publicKey,'base64').length===32&&Buffer.from(record.publicKey,'base64').toString('base64')===record.publicKey;
    if(!doc.credentials.every(valid)||!(doc.revoked||[]).every(valid))throw Error('Malformed phone record');
    const matches=doc.credentials.filter(record=>record.publicKey===publicKey);
    if(matches.length!==1)throw Error('Phone not uniquely enrolled');
    const phone=matches[0];
    if(doc.credentials.filter(record=>record.credentialId===phone.credentialId).length!==1||(doc.revoked||[]).some(record=>record.publicKey===publicKey||record.credentialId===phone.credentialId))throw Error('Phone revoked or ambiguous');
    return {scope,credentialId:phone.credentialId,publicKey,generation:state.generation,revision:state.revision};
  }
  return { handle, authorizePhone, close: () => db.close() };
}
module.exports = { initializeFixture, openAuthority };
