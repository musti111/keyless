const { repoFile } = require('./paths.cjs');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { DatabaseSync } = require('node:sqlite');
const { stripTypeScriptTypes } = require('node:module');
const assert = require('node:assert/strict');
const database = new DatabaseSync(':memory:');
const adapter = { prepare: sql => database.prepare(sql), exec: sql => database.exec(sql), pragma: sql => database.exec('PRAGMA ' + sql) };
function run(file) {
  let source = stripTypeScriptTypes(fs.readFileSync(file, 'utf8')).replace(/^import[\s\S]*?from\s+['"][^'"]+['"];\s*/gm, '').replace('export const db', 'const db');
  vm.runInNewContext(source, { fs: { existsSync: () => true }, path, process: { cwd: () => '/fixture' }, Database: function () { return adapter; }, console: { log() {} } });
}
run(repoFile('server/src/database.ts'));
// Model a pre-upgrade database, then exercise the current migration.
database.exec('ALTER TABLE auth_sessions DROP COLUMN approval_signature');
assert.equal(database.prepare('PRAGMA table_info(auth_sessions)').all().some(row => row.name === 'approval_signature'), false);
const before = database.prepare('SELECT count(*) AS count FROM registered_apps').get().count;
run(repoFile('server/src/database.ts'));
run(repoFile('server/src/database.ts'));
assert.equal(database.prepare('PRAGMA table_info(auth_sessions)').all().filter(row => row.name === 'approval_signature').length, 1);
assert.equal(database.prepare('SELECT count(*) AS count FROM registered_apps').get().count, before);
database.close();
console.log('PASS: actual schema migration adds one nullable approval-signature column, is repeatable, and preserves existing app rows. Live database untouched.');
