'use strict';
// Resolve independently of the caller's working directory on Windows and macOS.
module.exports = require('node:path').resolve(__dirname, '..', '..');
