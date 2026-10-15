'use strict';
const path = require('node:path'), { spawnSync } = require('node:child_process');
const suites = ['authority', 'keyless-integration', 'remote-recovery', 'remote-revocation', 'remote-lifecycle', 'web-enforcement', 'mobile-setup', 'mobile-lifecycle', 'mobile-completion', 'phone-relay', 'service-config', 'service-package', 'tls-server', 'render-adapter', 'hosted-provisioning', 'phone-proof', 'browser-signin', 'browser-trust', 'physical-recovery-setup'];
const result = spawnSync(process.execPath, ['--test', ...suites.map(name => path.join(__dirname, name + '.test.cjs'))], { stdio: 'inherit', timeout: 60000 });
if (result.error) console.error(result.error.message);
process.exitCode = result.status === 0 ? 0 : 1;
