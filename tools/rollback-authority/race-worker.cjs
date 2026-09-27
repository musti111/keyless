'use strict';
const { openAuthority } = require('./authority.cjs');
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => input += chunk);
process.stdin.on('end', () => {
  const { signingKey, envelope } = JSON.parse(input);
  const authority = openAuthority(process.argv[2], signingKey);
  try { authority.handle(envelope); process.stdout.write('committed'); }
  catch { process.exitCode = 2; process.stdout.write('refused'); }
  finally { authority.close(); }
});
