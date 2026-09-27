'use strict';
const fs = require('node:fs'), path = require('node:path'), { createRequire } = require('node:module');
const repo = process.env.KEYLESS_TEST_REPO || require('./repo-path.cjs');
const local = createRequire(path.join(repo, 'mobile/package.json')), ts = local('typescript');
require('./build-mobile-fixture.cjs').buildMobile(); require('./build-mobile-lifecycle-fixture.cjs').buildLifecycle();
const directory = path.join(__dirname, 'mobile');
const options = { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler,
  strict: true, skipLibCheck: true, noEmit: true, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true, allowSyntheticDefaultImports: true };
const host = ts.createCompilerHost(options);
const normalize = file => file.replaceAll('\\', '/').toLowerCase();
host.resolveModuleNames = (names, containingFile) => names.map(name => {
  const generated = normalize(containingFile).startsWith(normalize(directory) + '/');
  if (generated && name === './enrollment-authority') return { resolvedFileName: path.join(repo, 'mobile/src/crypto/enrollment-authority.ts'), extension: ts.Extension.Ts };
  const from = generated && !name.startsWith('.') ? path.join(repo, 'mobile/src/crypto/fixture.ts') : containingFile;
  return ts.resolveModuleName(name, from, options, host).resolvedModule;
});
const program = ts.createProgram(fs.readdirSync(directory).filter(file => /\.tsx?$/.test(file)).map(file => path.join(directory, file)), options, host);
const errors = ts.getPreEmitDiagnostics(program);
if (errors.length) { console.error(ts.formatDiagnosticsWithColorAndContext(errors, { getCanonicalFileName: x => x, getCurrentDirectory: () => __dirname, getNewLine: () => '\n' })); process.exitCode = 1; }
else console.log('PASS: generated mobile modules typecheck against installed Expo/React Native dependencies. No files emitted.');
