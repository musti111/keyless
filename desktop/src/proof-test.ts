import {
  createDesktopAuthProofMessage,
  getDesktopIdentity,
  signDesktopAuthProof,
} from './identity';

import {
  verify,
} from 'node:crypto';

const KEYLESS_SERVER =
  'http://localhost:3000';

const APP_ID =
  'demoapp';

const APP_NAME =
  'DemoApp';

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

type VerifiedDesktopProof = {
  status: 'verified';

  proofId: string;
  credentialId: string;

  computerDeviceId: string;
  computerName: string;

  appId: string;
  appName: string;

  verifiedAt: number;
};

// ==================================================
// REQUEST ONE-TIME PROOF CHALLENGE
// ==================================================

async function requestProofChallenge():
  Promise<DesktopProof> {
  const identity =
    getDesktopIdentity();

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

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      `Could not create proof challenge: ${message}`
    );
  }

  return response.json() as Promise<DesktopProof>;
}

// ==================================================
// SEND SIGNATURE TO KEYLESS SERVER
// ==================================================

async function verifyProofWithServer(
  proofId: string,
  signature: string
):
  Promise<VerifiedDesktopProof> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/proof/verify`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify({
          proofId,
          signature,
        }),
      }
    );

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      `Server rejected desktop proof: ${message}`
    );
  }

  return response.json() as Promise<VerifiedDesktopProof>;
}

// ==================================================
// TEST
// ==================================================

async function main() {
  try {
    console.log('');
    console.log(
      '=============================='
    );

    console.log(
      '   Keyless Desktop Proof Test'
    );

    console.log(
      '=============================='
    );

    console.log('');

    const identity =
      getDesktopIdentity();

    console.log(
      `Computer: ${identity.deviceName}`
    );

    console.log(
      `Device ID: ${identity.deviceId}`
    );

    console.log('');

    // ----------------------------------------------
    // STEP 1: SERVER CHALLENGE
    // ----------------------------------------------

    console.log(
      'Requesting one-time proof challenge...'
    );

    const proof =
      await requestProofChallenge();

    console.log(
      '✓ Challenge received'
    );

    console.log(
      `Proof ID: ${proof.proofId}`
    );

    console.log('');

    // ----------------------------------------------
    // STEP 2: DESKTOP SIGNS CHALLENGE
    // ----------------------------------------------

    console.log(
      'Signing challenge with desktop private key...'
    );

    const signed =
      signDesktopAuthProof({
        proofId:
          proof.proofId,

        challenge:
          proof.challenge,

        computerDeviceId:
          proof.computerDeviceId,

        computerPublicKey:
          proof.computerPublicKey,

        appId:
          proof.appId,

        appName:
          proof.appName,
      });

    console.log(
      '✓ Desktop challenge signed'
    );

    console.log('');

    // ----------------------------------------------
    // STEP 3: LOCAL VERIFICATION
    // ----------------------------------------------

    const message =
      createDesktopAuthProofMessage({
        proofId:
          proof.proofId,

        challenge:
          proof.challenge,

        computerDeviceId:
          proof.computerDeviceId,

        computerPublicKey:
          proof.computerPublicKey,

        appId:
          proof.appId,

        appName:
          proof.appName,
      });

    const localSignatureValid =
      verify(
        null,

        Buffer.from(
          message,
          'utf8'
        ),

        proof.computerPublicKey,

        Buffer.from(
          signed.signature,
          'base64'
        )
      );

    if (!localSignatureValid) {
      throw new Error(
        'Local desktop signature verification failed.'
      );
    }

    console.log(
      '✓ Signature verifies locally'
    );

    console.log('');

    // ----------------------------------------------
    // STEP 4: SERVER VERIFICATION
    // ----------------------------------------------

    console.log(
      'Sending signed proof to Keyless server...'
    );

    const verified =
      await verifyProofWithServer(
        proof.proofId,
        signed.signature
      );

    console.log(
      '✓ Keyless server verified desktop private-key possession'
    );

    console.log('');

    console.log(
      '=============================='
    );

    console.log(
      '      DESKTOP VERIFIED'
    );

    console.log(
      '=============================='
    );

    console.log('');

    console.log(
      `Computer: ${verified.computerName}`
    );

    console.log(
      `App: ${verified.appName}`
    );

    console.log(
      `Proof ID: ${verified.proofId}`
    );

    console.log('');

    console.log(
      'Mustafa\'s PC has cryptographically proven that it owns the private key associated with its paired Keyless identity.'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Desktop proof test failed.'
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
  }
}

main();