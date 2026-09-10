import {
  getDesktopIdentity,
  signDesktopAuthProof,
} from './identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

// ==================================================
// TYPES
// ==================================================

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

  status: 'pending';
};

type AuthSession = {
  authId: string;
  challenge: string;

  credentialId: string;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  appId: string;
  appName: string;

  createdAt: number;
  expiresAt: number;

  status: 'pending';
};

// ==================================================
// TEST
// ==================================================

async function main() {
  console.log('');
  console.log(
    'Keyless Auth Start Replay Test'
  );

  console.log(
    '------------------------------'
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

  // --------------------------------------------------
  // CREATE DESKTOP PROOF
  // --------------------------------------------------

  console.log('');
  console.log(
    '1. Requesting fresh desktop proof...'
  );

  const proofResponse =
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
            'keyless-auth-replay-test',

          appName:
            'Auth Replay Test',
        }),
      }
    );

  if (!proofResponse.ok) {
    throw new Error(
      `Could not create proof: ${await proofResponse.text()}`
    );
  }

  const proof =
    (await proofResponse.json()) as DesktopProof;

  console.log(
    '✓ Fresh proof received'
  );

  console.log(
    `Proof ID: ${proof.proofId}`
  );

  // --------------------------------------------------
  // SIGN DESKTOP PROOF
  // --------------------------------------------------

  console.log('');
  console.log(
    '2. Signing proof with real desktop private key...'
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
    '✓ Valid signature created'
  );

  // --------------------------------------------------
  // FIRST AUTH START
  // --------------------------------------------------

  console.log('');
  console.log(
    '3. Starting authentication with valid proof...'
  );

  const firstResponse =
    await fetch(
      `${KEYLESS_SERVER}/auth/start`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify({
          proofId:
            proof.proofId,

          signature:
            signed.signature,
        }),
      }
    );

  const firstText =
    await firstResponse.text();

  if (!firstResponse.ok) {
    throw new Error(
      `First authentication start failed: ${firstText}`
    );
  }

  const auth =
    JSON.parse(
      firstText
    ) as AuthSession;

  console.log(
    '✓ First authentication request created'
  );

  console.log(
    `Auth ID: ${auth.authId}`
  );

  // --------------------------------------------------
  // REPLAY SAME PROOF
  // --------------------------------------------------

  console.log('');
  console.log(
    '4. Replaying exact same desktop proof...'
  );

  const replayResponse =
    await fetch(
      `${KEYLESS_SERVER}/auth/start`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify({
          proofId:
            proof.proofId,

          signature:
            signed.signature,
        }),
      }
    );

  const replayText =
    await replayResponse.text();

  console.log('');

  if (replayResponse.ok) {
    console.error(
      '✗ SECURITY TEST FAILED'
    );

    console.error(
      'The same desktop proof created multiple authentication requests.'
    );

    console.error(
      replayText
    );

    process.exitCode = 1;

    return;
  }

  console.log(
    '✓ Authentication replay rejected'
  );

  console.log(
    `HTTP status: ${replayResponse.status}`
  );

  console.log(
    replayText
  );

  console.log('');
  console.log(
    '✓ AUTH START REPLAY PROTECTION PASSED'
  );

  console.log(
    'One desktop proof can create only one phone authentication request.'
  );

  console.log('');
  console.log(
    `Pending test Auth ID: ${auth.authId}`
  );

  console.log(
    'You can deny this test request on the phone.'
  );

  console.log('');
}

// ==================================================
// RUN
// ==================================================

main().catch(
  (error) => {
    console.error('');
    console.error(
      'Auth start replay test failed:'
    );

    console.error(
      error
    );

    process.exitCode = 1;
  }
);