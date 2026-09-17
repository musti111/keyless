'use strict';
// Raw mode prevents the terminal from echoing recovery secrets. No readline history.
function readTerminalLine(prompt, { input = process.stdin, output = process.stdout, signal, hidden = false, maxLength = 128 } = {}) {
  if (!input.isTTY || !output.isTTY || typeof input.setRawMode !== 'function') return Promise.reject(Error('Interactive terminal required'));
  if (signal?.aborted) return Promise.reject(Error('Cancelled'));
  return new Promise((resolve, reject) => {
    let value = '', done = false;
    const wasRaw = !!input.isRaw;
    function finish(error) {
      if (done) return; done = true;
      input.removeListener('data', data); input.removeListener('error', fail); input.removeListener('end', end);
      signal?.removeEventListener('abort', abort);
      input.setRawMode(wasRaw); input.pause(); output.write('\n');
      const result = value; value = ''; error ? reject(error) : resolve(result);
    }
    function fail() { finish(Error('Terminal input failed')); }
    function end() { finish(Error('Terminal closed')); }
    function abort() { finish(Error('Cancelled')); }
    function data(chunk) {
      for (const ch of chunk.toString('utf8')) {
        if (ch === '\u0003' || ch === '\u0004') return finish(Error('Cancelled'));
        if (ch === '\r' || ch === '\n') return finish();
        if (ch === '\b' || ch === '\u007f') { if (value) { value = value.slice(0, -1); if (!hidden) output.write('\b \b'); } continue; }
        if (ch < ' ' || ch > '~' || value.length >= maxLength) return finish(Error('Invalid input'));
        value += ch; if (!hidden) output.write(ch);
      }
    }
    input.setRawMode(true); input.on('data', data); input.once('error', fail); input.once('end', end);
    signal?.addEventListener('abort', abort, { once: true }); output.write(prompt); input.resume();
  });
}
module.exports = { readTerminalLine };
