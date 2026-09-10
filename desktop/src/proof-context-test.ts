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
// CREATE PROOF
// ==================================================

async function createProof(
  appId: string,
  appName: string
): Promise<DesktopProof> {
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

          appId,

          appName,
        }),
      }
    );

  if (!response.ok) {
    throw new Error(
      `Could not create proof: ${await response.text()}`
    );
  }

  return (
    await response.json()
  ) as DesktopProof;
}

// ==================================================
// VERIFY PROOF
// ==================================================

async function verifyProof(
  proofId: string,
  signature: string
) {
  return fetch(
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
}

// ==================================================
// TEST
// ==================================================

async function main() {
  console.log('');
  console.log(
    'Keyless Desktop Proof Context Test'
  );

  console.log(
    '----------------------------------'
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
  // CREATE PROOF A
  // --------------------------------------------------

  console.log('');
  console.log(
    '1. Creating Proof A...'
  );

  const proofA =
    await createProof(
      'keyless-context-test-a',
      'Context Test A'
    );

  console.log(
    '✓ Proof A created'
  );

  console.log(
    `Proof A ID: ${proofA.proofId}`
  );

  // --------------------------------------------------
  // CREATE PROOF B
  // --------------------------------------------------

  console.log('');
  console.log(
    '2. Creating separate Proof B...'
  );

  const proofB =
    await createProof(
      'keyless-context-test-b',
      'Context Test B'
    );

  console.log(
    '✓ Proof B created'
  );

  console.log(
    `Proof B ID: ${proofB.proofId}`
  );

  // --------------------------------------------------
  // SIGN PROOF A
  // --------------------------------------------------

  console.log('');
  console.log(
    '3. Signing Proof A with real desktop private key...'
  );

  const signedA =
    signDesktopAuthProof({
      proofId:
        proofA.proofId,

      challenge:
        proofA.challenge,

      computerDeviceId:
        proofA.computerDeviceId,

      computerPublicKey:
        proofA.computerPublicKey,

      appId:
        proofA.appId,

      appName:
        proofA.appName,
    });

  console.log(
    '✓ Proof A signature created'
  );

  // --------------------------------------------------
  // ATTACK: USE A SIGNATURE AGAINST B
  // --------------------------------------------------

  console.log('');
  console.log(
    '4. Attempting to use Proof A signature on Proof B...'
  );

  const attackResponse =
    await verifyProof(
      proofB.proofId,
      signedA.signature
    );

  const attackText =
    await attackResponse.text();

  console.log('');

  if (attackResponse.ok) {
    console.error(
      '✗ SECURITY TEST FAILED'
    );

    console.error(
      'A signature from Proof A was accepted for Proof B.'
    );

    console.error(
      attackText
    );

    process.exitCode = 1;

    return;
  }

  console.log(
    '✓ Cross-context signature rejected'
  );

  console.log(
    `HTTP status: ${attackResponse.status}`
  );

  console.log(
    attackText
  );

  // --------------------------------------------------
  // VERIFY ORIGINAL SIGNATURE STILL WORKS FOR A
  // --------------------------------------------------

  console.log('');
  console.log(
    '5. Verifying the same signature against its correct Proof A...'
  );

  const correctAResponse =
    await verifyProof(
      proofA.proofId,
      signedA.signature
    );

  const correctAText =
    await correctAResponse.text();

  if (!correctAResponse.ok) {
    console.error(
      '✗ Proof A unexpectedly failed'
    );

    console.error(
      correctAText
    );

    process.exitCode = 1;

    return;
  }

  console.log(
    '✓ Proof A accepted with its correct context'
  );

  // --------------------------------------------------
  // PROVE FAILED ATTACK DID NOT CONSUME PROOF B
  // --------------------------------------------------

  console.log('');
  console.log(
    '6. Signing Proof B correctly...'
  );

  const signedB =
    signDesktopAuthProof({
      proofId:
        proofB.proofId,

      challenge:
        proofB.challenge,

      computerDeviceId:
        proofB.computerDeviceId,

      computerPublicKey:
        proofB.computerPublicKey,

      appId:
        proofB.appId,

      appName:
        proofB.appName,
    });

  console.log(
    '✓ Correct Proof B signature created'
  );

  console.log('');
  console.log(
    '7. Verifying Proof B correctly...'
  );

  const correctBResponse =
    await verifyProof(
      proofB.proofId,
      signedB.signature
    );

  const correctBText =
    await correctBResponse.text();

  if (!correctBResponse.ok) {
    console.error(
      '✗ Proof B unexpectedly failed'
    );

    console.error(
      correctBText
    );

    process.exitCode = 1;

    return;
  }

  console.log(
    '✓ Proof B accepted with its correct context'
  );

  console.log('');
  console.log(
    '✓ DESKTOP PROOF CONTEXT BINDING PASSED'
  );

  console.log(
    'A valid signature cannot be moved to another proof, challenge, or app context.'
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
      'Proof context test failed:'
    );

    console.error(
      error
    );

    process.exitCode = 1;
  }
);