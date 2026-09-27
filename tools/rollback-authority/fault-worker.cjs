'use strict';
// Test fault only: simulate abrupt process loss after an uncommitted database write.
const { DatabaseSync } = require('node:sqlite');
const db = new DatabaseSync(process.argv[2]);
if (!db.prepare('SELECT audience FROM settings').get().audience.startsWith('fixture:')) throw Error('Fixture required');
db.exec("BEGIN IMMEDIATE; UPDATE anchors SET state='{}'");
process.exit(17);
