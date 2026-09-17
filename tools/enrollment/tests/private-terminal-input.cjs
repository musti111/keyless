'use strict';
const assert = require('node:assert/strict'), { PassThrough } = require('node:stream');
const { readTerminalLine } = require('../shared/private-terminal-input.cjs');
(async () => {
  const input = new PassThrough(), output = new PassThrough(); let text = '';
  input.isTTY = output.isTTY = true; input.setRawMode = value => { input.isRaw = value; };
  output.on('data', chunk => { text += chunk; });
  const result = readTerminalLine('Code: ', { input, output, hidden: true });
  input.write('PRIVATE-FIXTURE\r'); assert.equal(await result, 'PRIVATE-FIXTURE'); assert(!text.includes('PRIVATE')); assert.equal(input.isRaw, false);
  const controller = new AbortController();
  const cancelled = readTerminalLine('Code: ', { input, output, hidden: true, signal: controller.signal });
  input.write('PARTIAL'); controller.abort(); await assert.rejects(cancelled); assert(!text.includes('PARTIAL')); assert.equal(input.isRaw, false);
  const interrupted = readTerminalLine('Code: ', { input, output, hidden: true }); input.write('\u0003'); await assert.rejects(interrupted);
  assert.equal(input.listenerCount('data'), 0);
  console.log('PASS: recovery secret input is hidden, abortable and restores terminal mode.');
})().catch(error => { console.error(error); process.exitCode = 1; });
