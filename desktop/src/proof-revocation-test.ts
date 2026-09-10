import {
  getDesktopIdentity,
  signDesktopAuthProof,
} from './identity';

import * as readline from 'node:readline';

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
// WAIT FOR ENTER
// ==================================================

function waitForEnter():
  Promise<void> {
  return new Promise(
    (resolve) => {
      const rl =
        readline.createInterface({
          input:
            process.stdin,

          output:
            process.stdout,
        });

      rl.question(
        '',
        () => {
          rl.close();
          resolve();
        }
      );
    }
  );
}

// ==================================================
// TEST
// ==================================================

async function main() {
  console.log('');
  console.log(
    'Keyless Proof Revocation Test'
  );

  console.log(
    '-----------------------------'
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
  // CREATE REAL PROOF
  // --------------------------------------------------

  console.log('');
  console.log(
    '1. Requesting a real desktop proof while the PC is trusted...'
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
            'keyless-proof-revocation-test',

          appName:
            'Proof Revocation Test',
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
    '✓ Fresh desktop proof created'
  );

  console.log(
    `Proof ID: ${proof.proofId}`
  );

  // --------------------------------------------------
  // SIGN REAL PROOF
  // --------------------------------------------------

  console.log('');
  console.log(
    '2. Signing the proof with the real desktop private key...'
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

  // --------------------------------------------------
  // WAIT FOR PHONE REVOCATION
  // --------------------------------------------------

  console.log('');
  console.log(
    '3. NOW revoke Mustafa\'s PC from the Keyless phone app.'
  );

  console.log('');
  console.log(
    'Do NOT re-pair it yet.'
  );

  console.log(
    'After the phone confirms the computer is revoked,'
  );

  console.log(
    'come back here and press ENTER.'
  );

  console.log('');

  await waitForEnter();

  // --------------------------------------------------
  // TRY TO USE OLD VALID PROOF
  // --------------------------------------------------

  console.log('');
  console.log(
    '4. Attempting to use the previously valid proof after revocation...'
  );

  const response =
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

  const text =
    await response.text();

  console.log('');

  if (response.ok) {
    console.error(
      '✗ SECURITY TEST FAILED'
    );

    console.error(
      'A proof created before revocation was accepted afterward.'
    );

    console.error(
      text
    );

    process.exitCode = 1;

    return;
  }

  console.log(
    '✓ Pre-revocation proof rejected'
  );

  console.log(
    `HTTP status: ${response.status}`
  );

  console.log(
    text
  );

  console.log('');

  if (response.status === 410) {
    console.log(
      '✓ PROOF REVOCATION PROTECTION PASSED'
    );

    console.log(
      'Revoking the computer invalidated its outstanding desktop proof.'
    );
  } else {
    console.log(
      'The proof was rejected, but with an unexpected status.'
    );
  }

  console.log('');
}

// ==================================================
// RUN
// ==================================================

main().catch(
  (error) => {
    console.error('');
    console.error(
      'Proof revocation test failed:'
    );

    console.error(
      error
    );

    process.exitCode = 1;
  }
);