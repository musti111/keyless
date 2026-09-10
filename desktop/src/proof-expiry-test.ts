import {
  getDesktopIdentity,
  signDesktopAuthProof,
} from './identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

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

function sleep(
  milliseconds: number
) {
  return new Promise<void>(
    (resolve) => {
      setTimeout(
        resolve,
        milliseconds
      );
    }
  );
}

async function main() {
  console.log('');
  console.log(
    'Keyless Desktop Proof Expiry Test'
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
            'keyless-proof-expiry-test',

          appName:
            'Proof Expiry Test',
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

  console.log('');
  console.log(
    '2. Signing it immediately with the real desktop private key...'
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

  console.log('');
  console.log(
    '3. Waiting 65 seconds for the proof to expire...'
  );

  for (
    let remaining = 65;
    remaining > 0;
    remaining -= 5
  ) {
    console.log(
      `   ${remaining} seconds remaining...`
    );

    await sleep(
      Math.min(
        5,
        remaining
      ) * 1000
    );
  }

  console.log('');
  console.log(
    '4. Attempting to use the expired proof...'
  );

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
      'Server accepted an expired desktop proof.'
    );

    console.error(
      text
    );

    process.exitCode = 1;

    return;
  }

  console.log(
    '✓ Expired proof rejected'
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
      '✓ DESKTOP PROOF EXPIRY PROTECTION PASSED'
    );

    console.log(
      'A valid signature cannot revive an expired one-time proof.'
    );
  } else {
    console.log(
      'Proof was rejected, but with an unexpected status.'
    );
  }

  console.log('');
}

main().catch(
  (error) => {
    console.error('');
    console.error(
      'Proof expiry test failed:'
    );

    console.error(
      error
    );

    process.exitCode = 1;
  }
);