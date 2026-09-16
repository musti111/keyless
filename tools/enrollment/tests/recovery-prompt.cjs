'use strict';
const assert = require('node:assert/strict'), { PassThrough } = require('node:stream');
const { generateRecoveryCode } = require('../shared/recovery-code.cjs');
const { createLocalRecoveryPrompt } = require('../shared/local-recovery-prompt.cjs');
const draft = generateRecoveryCode({ appId: 'web-demo', origin: 'http://localhost:4000', desktopDeviceId: 'fixture', credentialId: 'phone', publicKey: Buffer.alloc(32, 1).toString('base64') });
const data = { code: draft.code, context: { origin: draft.record.origin, expiresAt: Date.now() + 60000, recoveryRecord: draft.record } };
function fixture() {
  const input = new PassThrough(), output = new PassThrough(); input.isTTY = true; output.isTTY = true;
  let text = ''; output.on('data', chunk => { text += chunk.toString(); });
  return { input, output, text: () => text, prompt: createLocalRecoveryPrompt({ input, output }) };
}
(async () => {
  let f = fixture(), pending = f.prompt(data); assert(f.text().includes(draft.code));
  f.input.write('saved ' + draft.record.id.slice(-8) + '\n'); assert.equal(await pending, true);
  f = fixture(); pending = f.prompt(data); f.input.write('yes\n'); assert.equal(await pending, false);
  f = fixture(); f.input.isTTY = false; assert.equal(await f.prompt(data), false); assert.equal(f.text(), '');
  f = fixture(); const controller = new AbortController(); pending = f.prompt(data, controller.signal);
  assert.equal(await f.prompt(data), false); controller.abort(); assert.equal(await pending, false);
  f = fixture(); assert.equal(await f.prompt({ ...data, code: 'invalid' }), false); assert.equal(f.text(), '');
  f = fixture(); assert.equal(await f.prompt({ ...data, context: { ...data.context, expiresAt: 0 } }), false);
  console.log('PASS: local recovery prompt requires TTY, valid matching code and exact save confirmation; cancellation, expiry, wrong answers and concurrent prompts refused.');
})().catch(error => { console.error(error); process.exitCode = 1; });
