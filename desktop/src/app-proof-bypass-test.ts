import {
  getDesktopIdentity,
} from './identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

const APP_ID =
  'demoapp';

const APP_NAME =
  'DemoApp';

// ==================================================
// HELPERS
// ==================================================

async function readBody(
  response: Response
): Promise<string> {
  try {
    return await response.text();
  } catch {
    return '';
  }
}

// ==================================================
// MAIN TEST
// ==================================================

async function main() {
  try {
    console.clear();

    console.log('');
    console.log(
      'Keyless Application Proof Bypass Test'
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
      `Claimed app: ${APP_NAME}`
    );

    console.log('');

    console.log(
      'Attempting legacy desktop-proof request...'
    );

    console.log('');

    /*
     * This deliberately uses the OLD request format.
     *
     * Before application private-key authentication,
     * /auth/proof/start accepted:
     *
     * - computerDeviceId
     * - computerPublicKey
     * - appId
     * - appName
     *
     * That must no longer be sufficient.
     *
     * The server should now require:
     *
     * - appProofId
     * - appSignature
     */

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
              APP_ID,

            appName:
              APP_NAME,
          }),
        }
      );

    const body =
      await readBody(
        response
      );

    if (
      response.ok
    ) {
      throw new Error(
        'SECURITY FAILURE: Legacy request created a desktop authentication proof without application private-key proof.'
      );
    }

    console.log(
      '✓ Legacy application bypass rejected'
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
      400
    ) {
      throw new Error(
        `Expected HTTP 400, received HTTP ${response.status}.`
      );
    }

    if (
      !body.includes(
        'appProofId and appSignature are required'
      )
    ) {
      throw new Error(
        'Request was rejected, but not because application proof was required.'
      );
    }

    console.log(
      '✓ APPLICATION PROOF BYPASS PROTECTION PASSED'
    );

    console.log('');

    console.log(
      'Knowing the registered app ID and trusted'
    );

    console.log(
      'computer details is no longer enough to'
    );

    console.log(
      'obtain a desktop authentication proof.'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Application proof bypass test failed.'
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