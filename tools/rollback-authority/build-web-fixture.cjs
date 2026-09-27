'use strict';
const fs = require('node:fs'), path = require('node:path');
function build() {
  const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
  let source = fs.readFileSync(path.join(repo, 'web-demo/src/index.ts'), 'utf8').replaceAll('\r\n', '\n');
  function replace(old, next, count = 1) {
    if (source.split(old).length - 1 !== count) throw Error('Web Demo source changed: fixture patch needs review: ' + old.slice(0, 70));
    source = source.split(old).join(next);
  }
  replace('function loadTrustedPhoneKeys(): Map<string, ReturnType<typeof createPublicKey>> {', 'async function loadTrustedPhoneKeys(): Promise<Map<string, ReturnType<typeof createPublicKey>>> {');
  replace("const document = JSON.parse(fs.readFileSync(filename, 'utf8'));", "const bytes = fs.readFileSync(filename);\n  if (!await rollbackAuthority.accepts(rollbackScope, bytes)) throw new Error('Authority unavailable or trust is stale');\n  const document = JSON.parse(bytes.toString('utf8'));");
  replace('loadTrustedPhoneKeys();', '// Each fixture request checks the authority; there is no cached startup grant.');
  replace('function isWebSessionTrusted(session: WebDemoSession): boolean {', 'async function isWebSessionTrusted(session: WebDemoSession): Promise<boolean> {');
  replace('const key = loadTrustedPhoneKeys().get(', 'const key = (await loadTrustedPhoneKeys()).get(', 2);
  replace("if (key && key.export({ format: 'der', type: 'spki' }).toString('base64') === session.phonePublicKey) return true;", "if (key && webDemoSessions.get(session.sessionId) === session && session.expiresAt > Date.now() && key.export({ format: 'der', type: 'spki' }).toString('base64') === session.phonePublicKey) return true;");
  replace('function verifyPinnedPhoneApproval(transaction: PendingWebTransaction, signature: unknown): boolean {', 'async function verifyPinnedPhoneApproval(transaction: PendingWebTransaction, signature: unknown): Promise<boolean> {');
  replace('!loadTrustedPhoneKeys().has(authSession.credentialId)', '!(await loadTrustedPhoneKeys()).has(authSession.credentialId)');
  replace('!isWebSessionTrusted(existingSession)', '!await isWebSessionTrusted(existingSession)');
  replace('!isWebSessionTrusted(session)', '!await isWebSessionTrusted(session)', 2);
  replace('!verifyPinnedPhoneApproval(transaction, authSession.approvalSignature)', '!await verifyPinnedPhoneApproval(transaction, authSession.approvalSignature)');
  replace("liveTransaction.status !==\n          'pending'", "liveTransaction.status !==\n          'pending' || transaction.expiresAt <= Date.now() || transaction.browserBinding.expiresAt <= Date.now()");
  replace("app.get('/api/phones', (req, res) => {", "app.get('/api/phones', async (req, res) => {");
  replace("const document = JSON.parse(fs.readFileSync(path.join(testDirectory || path.join(process.cwd(), '.keyless'), 'trusted-phone-keys.json'), 'utf8'));", "const bytes = fs.readFileSync(path.join(testDirectory || path.join(process.cwd(), '.keyless'), 'trusted-phone-keys.json'));\n    if (!await rollbackAuthority.accepts(rollbackScope, bytes) || webDemoSessions.get(session.sessionId) !== session || session.expiresAt <= Date.now()) throw new Error('Trust changed');\n    const document = JSON.parse(bytes.toString('utf8'));");
  replace("'/api/session',\n  (", "'/api/session',\n  async (");
  source = `// GENERATED DISPOSABLE FIXTURE ONLY. Never install as live Web Demo.\nconst rollbackAuthority = (globalThis as any).__fixtureAuthority;\nconst rollbackScope = (globalThis as any).__fixtureScope;\nif (process.env?.KEYLESS_ISOLATED_SIGNIN_TEST !== '1' || !rollbackAuthority || !String(rollbackScope).startsWith('fixture:')) throw new Error('Isolated authority fixture required');\n` + source;
  const filename = path.join(__dirname, 'web-demo-fixture.ts');
  fs.writeFileSync(filename, source);
  return filename;
}
module.exports = { build };
if (require.main === module) console.log(build());
