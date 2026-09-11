const path = require('node:path');
const repoRoot = process.env.KEYLESS_TEST_ROOT || path.resolve(__dirname, '../..');
module.exports = { repoFile: relative => path.join(repoRoot, relative) };
