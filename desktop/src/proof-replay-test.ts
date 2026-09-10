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

// ==================================================
// TEST
// ==================================================

async function main() {
  console.log('');
  console.log(
    'Keyless Desktop Proof Replay Test'
  );
  console.log(
    '---------------------------------'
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
            'keyless-proof-replay-test',

          appName:
            'Proof Replay Test',
        }),
      }
    );

  if (!proofResponse.ok) {
    const errorText =
      await proofResponse.text();

    throw new Error(
      `Could not create proof: ${errorText}`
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
    '✓ Valid desktop signature created'
  );

  console.log('');
  console.log(
    '3. Using proof for the first time...'
  );

  const firstResponse =
    await fetch(
      `${KEYLESS_SERVER}/auth/proof/verify`,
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
      `First proof use unexpectedly failed: ${firstText}`
    );
  }

  console.log(
    '✓ First use accepted'
  );

  console.log(
    firstText
  );

  console.log('');
  console.log(
    '4. Replaying EXACT same proof and signature...'
  );

  const replayResponse =
    await fetch(
      `${KEYLESS_SERVER}/auth/proof/verify`,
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
      'Server accepted the same desktop proof twice.'
    );

    console.error(
      replayText
    );

    process.exitCode = 1;

    return;
  }

  console.log(
    '✓ Replay rejected'
  );

  console.log(
    `HTTP status: ${replayResponse.status}`
  );

  console.log(
    replayText
  );

  console.log('');
  console.log(
    '✓ DESKTOP PROOF REPLAY PROTECTION PASSED'
  );

  console.log(
    'A valid one-time desktop proof cannot be reused.'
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
      'Proof replay test failed:'
    );

    console.error(
      error
    );

    process.exitCode = 1;
  }
);