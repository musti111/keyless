const { repoFile } = require('./paths.cjs');
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const { stripTypeScriptTypes } = require('node:module');
const agent = fs.readFileSync(repoFile('desktop/src/web-agent.ts'), 'utf8');
const web = fs.readFileSync(repoFile('web-demo/src/index.ts'), 'utf8');
// Parse both complete TypeScript files without executing their servers.
stripTypeScriptTypes(agent);
stripTypeScriptTypes(web);
const bootstrapFunctions = agent.slice(agent.indexOf('function createBootstrapCode()'), agent.indexOf('// BROWSER REGISTRATION MESSAGE'));
const registerStart = agent.indexOf('      const bootstrap =', agent.indexOf("'/browser/register'"));
const registerEnd = agent.indexOf('      const registrationMessage =', registerStart);
const context = vm.createContext({ now: 1000, Date: { now: () => context.now }, randomInt: () => 1234 });
vm.runInContext(stripTypeScriptTypes(`
let browserBootstrap = null;
const BROWSER_BOOTSTRAP_TTL_MS = 600000;
const MAX_BROWSER_BOOTSTRAP_ATTEMPTS = 5;
${bootstrapFunctions}
function checkRegistration(code) {
  const req = {}, res = {};
  const validation = { request: { bootstrapCode: code } };
  const safeStringEquals = (a, b) => a === b;
  const sendJson = (req, res, status, body) => ({ status, body });
  ${agent.slice(registerStart, registerEnd)}
  return { status: 200 };
}
`), context);
const evaluate = code => vm.runInContext(code, context);
const printed = evaluate('ensureBrowserBootstrap()');
assert.equal(printed.code, '00001234');
assert.equal(evaluate("checkRegistration('00001234').status"), 200);
assert.equal(evaluate("checkRegistration('99999999').status"), 401);
context.now = printed.expiresAt;
assert.strictEqual(evaluate('ensureBrowserBootstrap()'), printed, 'Status reads must retain the printed code at expiry');
assert.equal(evaluate("checkRegistration('00001234').status"), 410, 'Exact expiry must reject registration');
context.now += 1000;
assert.equal(evaluate("checkRegistration('00001234').status"), 410);
assert.strictEqual(evaluate('ensureBrowserBootstrap()'), printed, 'Repeated expired requests must not rotate the code');
evaluate('browserBootstrap = null');
assert.ok(evaluate('ensureBrowserBootstrap().expiresAt') > printed.expiresAt, 'Fresh startup creates a fresh validity period');
const browserStart = web.indexOf('    async function ensureBrowserClient()');
const browserEnd = web.indexOf('    // ================================================', browserStart);
// The function is embedded inside a template literal: decode its escapes as served.
const browserFunction = vm.runInNewContext('`' + web.slice(browserStart, browserEnd) + '`');
let prompts = 0;
let status = { registered: false, bootstrapExpiresAt: 5000 };
const browser = vm.createContext({
  window: { isSecureContext: true, crypto: { subtle: {} }, indexedDB: {}, prompt: () => { prompts++; return '00001234'; } },
  KEYLESS_AGENT: '', Date: { now: () => 5000 },
  fetch: async () => ({ ok: true }), readJson: async () => status,
  getStoredBrowserClient: async () => null, registerBrowserClient: async code => code,
});
vm.runInContext(browserFunction, browser);
(async () => {
  await assert.rejects(vm.runInContext('ensureBrowserClient()', browser), /expired/);
  assert.equal(prompts, 0, 'Expired status should not open a code prompt');
  status.bootstrapExpiresAt = 6000;
  assert.equal(await vm.runInContext('ensureBrowserClient()', browser), '00001234');
  assert.equal(prompts, 1);
  console.log('PASS: full-file TypeScript parsing; valid/incorrect codes; exact and repeated expiry; no silent rotation; fresh startup; browser expiry guidance and valid setup.');
})().catch(error => { console.error(error); process.exitCode = 1; });
