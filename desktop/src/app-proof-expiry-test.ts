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

// ==================================================
// HELPERS
// ==================================================

function sleep(
  milliseconds: number
) {
  return new Promise<void>(
    (resolve) =>
      setTimeout(
        resolve,
        milliseconds
      )
  );
}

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
      'Keyless Application Proof Expiry Test'
    );

    console.log(
      '-------------------------------------'
    );

    console.log('');

    const identity =
      getDesktopIdentity();

    // ------------------------------------------------
    // CREATE APPLICATION CHALLENGE
    // ------------------------------------------------

    console.log(
      'Requesting application challenge...'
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
        `Could not create application challenge: ${await readBody(
          challengeResponse
        )}`
      );
    }

    const appProof =
      await challengeResponse.json() as AppProof;

    console.log(
      '✓ Application challenge created'
    );

    console.log(
      `App Proof ID: ${appProof.appProofId}`
    );

    console.log('');

    // ------------------------------------------------
    // CREATE A VALID SIGNATURE
    // ------------------------------------------------

    const signedProof =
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

    console.log(
      '✓ Valid DemoApp signature created'
    );

    console.log('');

    // ------------------------------------------------
    // WAIT UNTIL SERVER EXPIRY
    // ------------------------------------------------

    const waitMilliseconds =
      Math.max(
        0,
        appProof.expiresAt -
          Date.now() +
          1500
      );

    const waitSeconds =
      Math.ceil(
        waitMilliseconds /
          1000
      );

    console.log(
      `Waiting approximately ${waitSeconds} seconds for the proof to expire...`
    );

    console.log('');

    await sleep(
      waitMilliseconds
    );

    // ------------------------------------------------
    // TRY VALID SIGNATURE AFTER EXPIRY
    // ------------------------------------------------

    console.log(
      'Attempting to use the valid signature after expiry...'
    );

    const expiredResponse =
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
              signedProof.signature,
          }),
        }
      );

    const expiredBody =
      await readBody(
        expiredResponse
      );

    if (
      expiredResponse.ok
    ) {
      throw new Error(
        'SECURITY FAILURE: Expired application proof was accepted.'
      );
    }

    console.log(
      '✓ Expired application proof rejected'
    );

    console.log(
      `HTTP status: ${expiredResponse.status}`
    );

    console.log(
      expiredBody
    );

    console.log('');

    if (
      expiredResponse.status !==
      410
    ) {
      throw new Error(
        `Expected HTTP 410, received HTTP ${expiredResponse.status}.`
      );
    }

    if (
      !expiredBody.includes(
        'Application authentication proof expired'
      )
    ) {
      throw new Error(
        'Proof was rejected, but not for the expected expiry reason.'
      );
    }

    console.log(
      '✓ APPLICATION PROOF EXPIRY PROTECTION PASSED'
    );

    console.log('');

    console.log(
      'Even a legitimate DemoApp signature cannot'
    );

    console.log(
      'authorize a desktop proof after its'
    );

    console.log(
      'one-time application challenge expires.'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Application proof expiry test failed.'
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