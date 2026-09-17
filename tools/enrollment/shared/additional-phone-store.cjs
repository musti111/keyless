'use strict';
const { createRecoveryStore } = require('./recovery-store.cjs');

// Persistence only. The add-phone verifier must still authorize the candidate
// against this revision. All mutations share recovery's validation and lock so
// adding a phone cannot discard recovery metadata or overwrite a recovery race.
function createAdditionalPhoneStore(directory) {
  const store = createRecoveryStore(directory);
  return {
    snapshot() {
      const state = store.snapshot();
      return Object.freeze({ revision: state.revision, credentials: Object.freeze(state.credentials.filter(p => !state.revoked.some(r => r.credentialId === p.credentialId || r.publicKey === p.publicKey))) });
    },
    append: store.append,
  };
}
module.exports = { createAdditionalPhoneStore };
