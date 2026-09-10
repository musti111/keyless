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
      'Keyless Application Proof Replay Test'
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
    // SIGN VALID CHALLENGE
    // ------------------------------------------------

    console.log(
      'Signing challenge with DemoApp private key...'
    );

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
    // FIRST USE
    // ------------------------------------------------

    console.log(
      'Using application proof for the first time...'
    );

    const firstResponse =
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

    const firstBody =
      await readBody(
        firstResponse
      );

    if (
      !firstResponse.ok
    ) {
      throw new Error(
        `Valid application proof was rejected: ${firstBody}`
      );
    }

    const desktopProof =
      JSON.parse(
        firstBody
      ) as DesktopProof;

    console.log(
      '✓ First use accepted'
    );

    console.log(
      `Desktop Proof ID: ${desktopProof.proofId}`
    );

    console.log('');

    // ------------------------------------------------
    // REPLAY ATTACK
    // ------------------------------------------------

    console.log(
      'Replaying the exact same valid application proof...'
    );

    const replayResponse =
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

    const replayBody =
      await readBody(
        replayResponse
      );

    if (
      replayResponse.ok
    ) {
      throw new Error(
        'SECURITY FAILURE: Replayed application proof was accepted.'
      );
    }

    console.log(
      '✓ Replay rejected'
    );

    console.log(
      `HTTP status: ${replayResponse.status}`
    );

    console.log(
      replayBody
    );

    console.log('');

    if (
      replayResponse.status !==
      409
    ) {
      throw new Error(
        `Expected HTTP 409, received HTTP ${replayResponse.status}.`
      );
    }

    if (
      !replayBody.includes(
        'Application authentication proof has already been used'
      )
    ) {
      throw new Error(
        'Replay was rejected, but not for the expected one-time proof reason.'
      );
    }

    console.log(
      '✓ APPLICATION PROOF REPLAY PROTECTION PASSED'
    );

    console.log('');

    console.log(
      'A valid DemoApp signature can authorize'
    );

    console.log(
      'only one desktop authentication proof.'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Application proof replay test failed.'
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