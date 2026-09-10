import {
  getDesktopIdentity,
} from './identity';

import {
  signAppProof,
} from './app-identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

const APP_ID =
  'demoapp';

// ==================================================
// TYPES
// ==================================================

type AppProof = {
  appProofId: string;
  challenge: string;

  appId: string;
  appName: string;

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

type DesktopProof = {
  proofId: string;
  challenge: string;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  appId: string;
  appName: string;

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
      'Keyless Application Proof Forgery Test'
    );

    console.log(
      '--------------------------------------'
    );

    console.log('');

    const identity =
      getDesktopIdentity();

    // ------------------------------------------------
    // CREATE REAL SERVER CHALLENGE
    // ------------------------------------------------

    console.log(
      'Requesting real DemoApp challenge...'
    );

    const challengeResponse =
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
              APP_ID,
          }),
        }
      );

    if (
      !challengeResponse.ok
    ) {
      throw new Error(
        `Could not create app challenge: ${await readBody(
          challengeResponse
        )}`
      );
    }

    const appProof =
      await challengeResponse.json() as AppProof;

    console.log(
      '✓ Real application challenge created'
    );

    console.log(
      `App Proof ID: ${appProof.appProofId}`
    );

    console.log('');

    // ------------------------------------------------
    // ATTACK: FAKE SIGNATURE
    // ------------------------------------------------

    /*
     * This is deliberately NOT signed using
     * DemoApp's private key.
     *
     * An attacker may know:
     *
     * appId
     * appProofId
     * challenge
     * desktop public information
     *
     * but should still be unable to authenticate
     * as DemoApp without the private key.
     */

    const fakeSignature =
      Buffer.alloc(
        64,
        7
      ).toString(
        'base64'
      );

    console.log(
      'Attempting to impersonate DemoApp with fake signature...'
    );

    const fakeResponse =
      await fetch(
        `${KEYLESS_SERVER}/auth/proof/start`,
        {
          method: 'POST',

          headers: {
            'Content-Type':
              'application/json',
          },

          body: JSON.stringify({
            appProofId:
              appProof.appProofId,

            appSignature:
              fakeSignature,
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
        'SECURITY FAILURE: Fake application signature created a desktop authentication proof.'
      );
    }

    console.log(
      '✓ Fake application signature rejected'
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
      401
    ) {
      throw new Error(
        `Expected HTTP 401, received HTTP ${fakeResponse.status}.`
      );
    }

    // ------------------------------------------------
    // VERIFY FAILED ATTACK DID NOT CONSUME CHALLENGE
    // ------------------------------------------------

    console.log(
      'Checking that failed forgery did not consume the challenge...'
    );

    const realSignature =
      signAppProof({
        proofId:
          appProof.appProofId,

        challenge:
          appProof.challenge,

        appId:
          appProof.appId,

        computerDeviceId:
          appProof.computerDeviceId,

        computerPublicKey:
          appProof.computerPublicKey,
      });

    const realResponse =
      await fetch(
        `${KEYLESS_SERVER}/auth/proof/start`,
        {
          method: 'POST',

          headers: {
            'Content-Type':
              'application/json',
          },

          body: JSON.stringify({
            appProofId:
              appProof.appProofId,

            appSignature:
              realSignature.signature,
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
        `Correct application signature was rejected after failed forgery: ${realBody}`
      );
    }

    const desktopProof =
      JSON.parse(
        realBody
      ) as DesktopProof;

    console.log(
      '✓ Correct DemoApp signature accepted'
    );

    console.log(
      `Desktop Proof ID: ${desktopProof.proofId}`
    );

    console.log('');

    console.log(
      '✓ FAILED FORGERY LEFT REAL PROOF USABLE'
    );

    console.log('');

    console.log(
      '✓ APPLICATION PRIVATE-KEY PROTECTION PASSED'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Application proof forgery test failed.'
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