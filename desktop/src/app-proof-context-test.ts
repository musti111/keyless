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

async function createAppProof():
  Promise<AppProof> {
  const identity =
    getDesktopIdentity();

  const response =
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

  if (!response.ok) {
    throw new Error(
      `Could not create application challenge: ${await readBody(
        response
      )}`
    );
  }

  return response.json() as Promise<AppProof>;
}

async function useAppProof(
  appProofId: string,
  appSignature: string
): Promise<Response> {
  return fetch(
    `${KEYLESS_SERVER}/auth/proof/start`,
    {
      method: 'POST',

      headers: {
        'Content-Type':
          'application/json',
      },

      body: JSON.stringify({
        appProofId,
        appSignature,
      }),
    }
  );
}

// ==================================================
// MAIN TEST
// ==================================================

async function main() {
  try {
    console.clear();

    console.log('');
    console.log(
      'Keyless Application Proof Context Test'
    );

    console.log(
      '--------------------------------------'
    );

    console.log('');

    // ------------------------------------------------
    // CREATE TWO INDEPENDENT SERVER CHALLENGES
    // ------------------------------------------------

    console.log(
      'Creating Application Proof A...'
    );

    const proofA =
      await createAppProof();

    console.log(
      `✓ Proof A: ${proofA.appProofId}`
    );

    console.log('');

    console.log(
      'Creating Application Proof B...'
    );

    const proofB =
      await createAppProof();

    console.log(
      `✓ Proof B: ${proofB.appProofId}`
    );

    console.log('');

    if (
      proofA.appProofId ===
      proofB.appProofId
    ) {
      throw new Error(
        'Server returned duplicate application proof IDs.'
      );
    }

    if (
      proofA.challenge ===
      proofB.challenge
    ) {
      throw new Error(
        'Server returned duplicate application challenges.'
      );
    }

    // ------------------------------------------------
    // SIGN PROOF A
    // ------------------------------------------------

    console.log(
      'Signing Proof A...'
    );

    const signatureA =
      signAppProof({
        proofId:
          proofA.appProofId,

        challenge:
          proofA.challenge,

        appId:
          proofA.appId,

        computerDeviceId:
          proofA.computerDeviceId,

        computerPublicKey:
          proofA.computerPublicKey,
      });

    console.log(
      '✓ Proof A signed correctly'
    );

    console.log('');

    // ------------------------------------------------
    // ATTACK:
    // USE PROOF A SIGNATURE AGAINST PROOF B
    // ------------------------------------------------

    console.log(
      'Attempting to use Proof A signature with Proof B...'
    );

    const crossContextResponse =
      await useAppProof(
        proofB.appProofId,
        signatureA.signature
      );

    const crossContextBody =
      await readBody(
        crossContextResponse
      );

    if (
      crossContextResponse.ok
    ) {
      throw new Error(
        'SECURITY FAILURE: Signature from Proof A was accepted for Proof B.'
      );
    }

    console.log(
      '✓ Cross-context application signature rejected'
    );

    console.log(
      `HTTP status: ${crossContextResponse.status}`
    );

    console.log(
      crossContextBody
    );

    console.log('');

    if (
      crossContextResponse.status !==
      401
    ) {
      throw new Error(
        `Expected HTTP 401, received HTTP ${crossContextResponse.status}.`
      );
    }

    if (
      !crossContextBody.includes(
        'Application private-key proof is invalid'
      )
    ) {
      throw new Error(
        'Cross-context signature was rejected for an unexpected reason.'
      );
    }

    // ------------------------------------------------
    // PROVE PROOF B IS STILL USABLE
    // ------------------------------------------------

    console.log(
      'Checking Proof B is still usable with its correct signature...'
    );

    const signatureB =
      signAppProof({
        proofId:
          proofB.appProofId,

        challenge:
          proofB.challenge,

        appId:
          proofB.appId,

        computerDeviceId:
          proofB.computerDeviceId,

        computerPublicKey:
          proofB.computerPublicKey,
      });

    const correctBResponse =
      await useAppProof(
        proofB.appProofId,
        signatureB.signature
      );

    const correctBBody =
      await readBody(
        correctBResponse
      );

    if (
      !correctBResponse.ok
    ) {
      throw new Error(
        `Correct Proof B signature was rejected: ${correctBBody}`
      );
    }

    const desktopProofB =
      JSON.parse(
        correctBBody
      ) as DesktopProof;

    console.log(
      '✓ Proof B accepted with its correct context'
    );

    console.log(
      `Desktop Proof B: ${desktopProofB.proofId}`
    );

    console.log('');

    // ------------------------------------------------
    // PROVE PROOF A IS ALSO STILL USABLE
    // ------------------------------------------------

    console.log(
      'Checking Proof A still works with its original context...'
    );

    const correctAResponse =
      await useAppProof(
        proofA.appProofId,
        signatureA.signature
      );

    const correctABody =
      await readBody(
        correctAResponse
      );

    if (
      !correctAResponse.ok
    ) {
      throw new Error(
        `Correct Proof A signature was rejected: ${correctABody}`
      );
    }

    const desktopProofA =
      JSON.parse(
        correctABody
      ) as DesktopProof;

    console.log(
      '✓ Proof A accepted with its correct context'
    );

    console.log(
      `Desktop Proof A: ${desktopProofA.proofId}`
    );

    console.log('');

    console.log(
      '✓ APPLICATION PROOF CONTEXT BINDING PASSED'
    );

    console.log('');

    console.log(
      'A signature is bound to the exact'
    );

    console.log(
      'server-issued proof ID, challenge, app,'
    );

    console.log(
      'computer device ID and computer public key.'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Application proof context test failed.'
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
