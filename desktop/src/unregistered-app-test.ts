import {
  getDesktopIdentity,
} from './identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

const FAKE_APP_ID =
  'definitely-not-registered';

const FAKE_APP_NAME =
  'Fake Banking App';

// ==================================================
// MAIN TEST
// ==================================================

async function main() {
  try {
    console.clear();

    console.log('');
    console.log(
      'Keyless Unregistered Application Test'
    );

    console.log(
      '-------------------------------------'
    );

    console.log('');

    const identity =
      getDesktopIdentity();

    console.log(
      `Trusted computer: ${identity.deviceName}`
    );

    console.log(
      `Unregistered app ID: ${FAKE_APP_ID}`
    );

    console.log(
      `Claimed app name: ${FAKE_APP_NAME}`
    );

    console.log('');

    console.log(
      'Attempting to request a desktop proof...'
    );

    const response =
      await fetch(
        `${KEYLESS_SERVER}/auth/proof/start`,
        {
          method: 'POST',

          headers: {
            'Content-Type':
              'application/json',
          },

          body: JSON.stringify({
            computerDeviceId:
              identity.deviceId,

            computerPublicKey:
              identity.publicKey,

            appId:
              FAKE_APP_ID,

            appName:
              FAKE_APP_NAME,
          }),
        }
      );

    const body =
      await response.text();

    console.log('');

    if (response.ok) {
      console.error(
        '✗ SECURITY TEST FAILED'
      );

      console.error(
        'The server created a desktop proof for an unregistered application.'
      );

      console.error('');

      console.error(
        body
      );

      process.exitCode = 1;

      return;
    }

    console.log(
      '✓ Server rejected unregistered application'
    );

    console.log(
      `HTTP status: ${response.status}`
    );

    console.log(
      body
    );

    console.log('');

    if (
      response.status !==
      403
    ) {
      throw new Error(
        `Expected HTTP 403 but received HTTP ${response.status}.`
      );
    }

    if (
      !body.includes(
        'Application is not registered with Keyless'
      )
    ) {
      throw new Error(
        'Server rejected the request, but not for the expected application-registration reason.'
      );
    }

    console.log(
      '✓ UNREGISTERED APPLICATION PROTECTION PASSED'
    );

    console.log('');

    console.log(
      'An unknown app ID cannot obtain a'
    );

    console.log(
      'desktop authentication proof.'
    );

    console.log('');

    console.log(
      'Therefore it cannot progress to'
    );

    console.log(
      'a Keyless phone sign-in request.'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Unregistered application test failed.'
    );

    if (
      error instanceof Error
    ) {
      console.error(
        error.message
      );
    } else {
      console.error(
        error
      );
    }

    console.log('');

    process.exitCode = 1;
  }
}

main();