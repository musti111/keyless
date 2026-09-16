'use strict';
const readline = require('node:readline');
const { verifyRecoveryCode } = require('./recovery-code.cjs');
function createLocalRecoveryPrompt({ input = process.stdin, output = process.stdout, now = Date.now } = {}) {
  let busy = false;
  return async ({ context, code }, signal) => {
    if (busy || input.isTTY !== true || output.isTTY !== true || signal?.aborted || !verifyRecoveryCode(context.recoveryRecord, code)) return false;
    const remaining = context.expiresAt - now();
    if (!Number.isSafeInteger(remaining) || remaining <= 0 || remaining > 300000) return false;
    busy = true;
    return new Promise(resolve => {
      const rl = readline.createInterface({ input, output, terminal: false });
      let finished = false, timer;
      const finish = accepted => {
        if (finished) return; finished = true; clearTimeout(timer); busy = false;
        signal?.removeEventListener('abort', abort); rl.removeListener('line', answer); rl.removeListener('close', closed);
        input.removeListener('error', closed); output.removeListener('error', closed); rl.close(); resolve(accepted);
      };
      const abort = () => finish(false), closed = () => finish(false);
      const expected = 'saved ' + context.recoveryRecord.id.slice(-8);
      const answer = value => finish(!signal?.aborted && now() < context.expiresAt && value.trim() === expected);
      const label = value => JSON.stringify(String(value)).replace(/[\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, char => '\\u'+char.charCodeAt(0).toString(16).padStart(4,'0'));
      rl.on('line', answer); rl.once('close', closed); input.once('error', closed); output.once('error', closed);
      signal?.addEventListener('abort', abort, { once: true }); timer = setTimeout(abort, remaining);
      try {
        output.write('\nRECOVERY REHEARSAL ONLY — this code does not recover your live account.\nWebsite: '+label(context.origin)+
          '\nPhone: '+label(context.recoveryRecord.credentialId)+'\n\nTest recovery code:\n'+code+
          '\n\nSave this test code separately. Do not paste it into the browser or chat.\n'+
          'To confirm you saved it, type "'+expected+'". Any other answer cancels.\n> ');
      } catch { finish(false); }
      if (signal?.aborted) finish(false);
    });
  };
}
module.exports = { createLocalRecoveryPrompt };
