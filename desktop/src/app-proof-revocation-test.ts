import readline from 'node:readline/promises';

import {
  stdin as input,
  stdout as output,
} from 'node:process';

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
  const rl =
    readline.createInterface({
      input,
      output,
    });

  try {
    console.clear();

    console.log('');
    console.log(
      'Keyless Application Proof Revocation Test'
    );

    console.log(
      '-----------------------------------------'
    );

    console.log('');

    const identity =
      getDesktopIdentity();

    console.log(
      `Trusted computer: ${identity.deviceName}`
    );

    console.log('');

    // ------------------------------------------------
    // CREATE A REAL APPLICATION PROOF
    // ------------------------------------------------

    console.log(
      'Creating real DemoApp application challenge...'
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
      '✓ Pending application proof created'
    );

    console.log(
      `App Proof ID: ${appProof.appProofId}`
    );

    console.log('');

    // ------------------------------------------------
    // CREATE REAL SIGNATURE BEFORE REVOCATION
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
      '✓ Valid DemoApp signature prepared'
    );

    console.log('');

    console.log(
      'NOW REVOKE THIS COMPUTER FROM THE KEYLESS PHONE APP.'
    );

    console.log('');

    console.log(
      `Computer: ${identity.deviceName}`
    );

    console.log('');

    await rl.question(
      'After the phone says the computer is revoked, press Enter here...'
    );

    console.log('');

    // ------------------------------------------------
    // TRY TO USE PRE-REVOCATION APP PROOF
    // ------------------------------------------------

    console.log(
      'Attempting to use the pre-revocation application proof...'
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
            appProofId:
              appProof.appProofId,

            appSignature:
              signedProof.signature,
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
        'SECURITY FAILURE: Application proof created before computer revocation was accepted.'
      );
    }

    console.log(
      '✓ Pre-revocation application proof rejected'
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
      410
    ) {
      throw new Error(
        `Expected HTTP 410, received HTTP ${response.status}.`
      );
    }

    if (
      !body.includes(
        'Application authentication proof expired'
      )
    ) {
      throw new Error(
        'Application proof was rejected, but not because revocation expired it.'
      );
    }

    console.log(
      '✓ APPLICATION PROOF REVOCATION PROTECTION PASSED'
    );

    console.log('');

    console.log(
      'Revoking the trusted computer invalidated'
    );

    console.log(
      'the outstanding application challenge.'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Application proof revocation test failed.'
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
  } finally {
    rl.close();
  }
}

main();