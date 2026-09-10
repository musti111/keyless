import {
  getOrCreateWebAppIdentity,
} from './app-identity';

function main() {
  console.clear();

  console.log('');
  console.log(
    'Keyless Web Demo Identity'
  );

  console.log(
    '-------------------------'
  );

  console.log('');

  const identity =
    getOrCreateWebAppIdentity();

  console.log(
    '✓ Web Demo cryptographic identity ready'
  );

  console.log('');

  console.log(
    `App ID: ${identity.appId}`
  );

  console.log(
    `App name: ${identity.appName}`
  );

  console.log(
    `Origin: ${identity.origin}`
  );

  console.log('');

  console.log(
    'PUBLIC KEY:'
  );

  console.log('');

  console.log(
    identity.publicKey
  );

  console.log(
    'Private key remains inside web-demo/.keyless/'
  );

  console.log(
    'and must never be placed in browser JavaScript.'
  );

  console.log('');
}

main();