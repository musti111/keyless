import {
  getOrCreateAppIdentity,
} from './app-identity';

function main() {
  console.clear();

  console.log('');
  console.log(
    'Keyless DemoApp Identity'
  );

  console.log(
    '------------------------'
  );

  console.log('');

  const identity =
    getOrCreateAppIdentity();

  console.log(
    '✓ DemoApp cryptographic identity ready'
  );

  console.log('');

  console.log(
    `App ID: ${identity.appId}`
  );

  console.log(
    `App name: ${identity.appName}`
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
    'Private key remains inside desktop/.keyless/'
  );

  console.log(
    'and must never be copied into the server database.'
  );

  console.log('');
}

main();