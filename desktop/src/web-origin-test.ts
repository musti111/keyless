import {
  getDesktopIdentity,
} from './identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

const WEB_APP_ID =
  'web-demo';

const REAL_ORIGIN =
  'http://localhost:4000';

const FAKE_ORIGIN =
  'https://fake-site.example';

// ==================================================
// TYPES
// ==================================================

type AppProof = {
  appProofId: string;
  challenge: string;

  appId: string;
  appName: string;

  origin:
    | string
    | null;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  createdAt: number;
  expiresAt: number;

  status:
    | 'pending'
    | 'used'
    | 'expired';
};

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
      'Keyless Web Origin Binding Test'
    );

    console.log(
      '-------------------------------'
    );

    console.log('');

    const identity =
      getDesktopIdentity();

    console.log(
      `Trusted computer: ${identity.deviceName}`
    );

    console.log(
      `Web app: ${WEB_APP_ID}`
    );

    console.log('');

    // ------------------------------------------------
    // WRONG ORIGIN
    // ------------------------------------------------

    console.log(
      `Attempting unregistered origin: ${FAKE_ORIGIN}`
    );

    const fakeResponse =
      await fetch(
        `${KEYLESS_SERVER}/auth/app-proof/start`,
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
              WEB_APP_ID,

            origin:
              FAKE_ORIGIN,
          }),
        }
      );

    const fakeBody =
      await readBody(
        fakeResponse
      );

    if (
      fakeResponse.ok
    ) {
      throw new Error(
        'SECURITY FAILURE: Unregistered web origin was accepted.'
      );
    }

    console.log(
      '✓ Unregistered origin rejected'
    );

    console.log(
      `HTTP status: ${fakeResponse.status}`
    );

    console.log(
      fakeBody
    );

    console.log('');

    if (
      fakeResponse.status !==
      403
    ) {
      throw new Error(
        `Expected HTTP 403, received HTTP ${fakeResponse.status}.`
      );
    }

    // ------------------------------------------------
    // REGISTERED ORIGIN
    // ------------------------------------------------

    console.log(
      `Attempting registered origin: ${REAL_ORIGIN}`
    );

    const realResponse =
      await fetch(
        `${KEYLESS_SERVER}/auth/app-proof/start`,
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
              WEB_APP_ID,

            origin:
              REAL_ORIGIN,
          }),
        }
      );

    const realBody =
      await readBody(
        realResponse
      );

    if (
      !realResponse.ok
    ) {
      throw new Error(
        `Registered origin was rejected: ${realBody}`
      );
    }

    const appProof =
      JSON.parse(
        realBody
      ) as AppProof;

    console.log(
      '✓ Registered origin accepted'
    );

    console.log(
      `App Proof ID: ${appProof.appProofId}`
    );

    console.log(
      `Server-bound origin: ${appProof.origin}`
    );

    console.log('');

    if (
      appProof.origin !==
      REAL_ORIGIN
    ) {
      throw new Error(
        `Expected server-bound origin "${REAL_ORIGIN}", received "${appProof.origin}".`
      );
    }

    if (
      appProof.appId !==
      WEB_APP_ID
    ) {
      throw new Error(
        'Server returned the wrong web application ID.'
      );
    }

    if (
      appProof.appName !==
      'Web Demo'
    ) {
      throw new Error(
        `Expected authoritative app name "Web Demo", received "${appProof.appName}".`
      );
    }

    console.log(
      '✓ WEB ORIGIN BINDING PASSED'
    );

    console.log('');

    console.log(
      'Keyless rejected an unregistered website origin'
    );

    console.log(
      'and accepted only the exact registered origin.'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Web origin binding test failed.'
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