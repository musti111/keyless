import {
  getDesktopIdentity,
  signDesktopAuthProof,
} from './identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

const APP_ID =
  'demoapp';

const APP_NAME =
  'DemoApp';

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

  status:
    | 'pending'
    | 'used'
    | 'expired';
};

type AuthSession = {
  authId: string;
  challenge: string;

  credentialId: string;

  computerDeviceId: string;
  computerName: string;

  computerPublicKey:
    | string
    | null;

  appId: string;
  appName: string;

  createdAt: number;
  expiresAt: number;

  status:
    | 'pending'
    | 'approved'
    | 'denied'
    | 'expired';

  approvedAt:
    | number
    | null;
};

// ==================================================
// UTILITIES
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

async function readErrorResponse(
  response: Response
): Promise<string> {
  try {
    const text =
      await response.text();

    return (
      text ||
      `HTTP ${response.status}`
    );
  } catch {
    return `HTTP ${response.status}`;
  }
}

// ==================================================
// STEP 1
// REQUEST DESKTOP PROOF CHALLENGE
// ==================================================

async function requestDesktopProof():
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
      await readErrorResponse(
        response
      );

    throw new Error(
      `Could not request desktop proof: ${message}`
    );
  }

  return response.json() as Promise<DesktopProof>;
}

// ==================================================
// STEP 2
// START AUTH USING SIGNED DESKTOP PROOF
// ==================================================

async function startAuthentication():
  Promise<AuthSession> {
  const identity =
    getDesktopIdentity();

  console.log(
    'Requesting one-time desktop challenge...'
  );

  const proof =
    await requestDesktopProof();

  console.log(
    '✓ Desktop challenge received'
  );

  console.log(
    `Proof ID: ${proof.proofId}`
  );

  console.log('');

  /*
   * Sign the exact context returned by
   * the Keyless server.
   *
   * desktop-private.pem never leaves
   * this computer.
   */

  console.log(
    'Proving this computer owns its private key...'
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

  /*
   * /auth/start now accepts ONLY the
   * one-time proof ID and desktop signature.
   *
   * The server retrieves the device,
   * public key, credential and application
   * information from its own proof record.
   */

  console.log(
    'Sending private-key proof to Keyless...'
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

  if (!response.ok) {
    const message =
      await readErrorResponse(
        response
      );

    throw new Error(
      `Could not start protected sign-in: ${message}`
    );
  }

  const auth =
    await response.json() as AuthSession;

  /*
   * Sanity checks.
   *
   * The authentication session returned
   * by the server should still refer to
   * this exact computer and application.
   */

  if (
    auth.computerDeviceId !==
    identity.deviceId
  ) {
    throw new Error(
      'Server returned an authentication request for a different computer.'
    );
  }

  if (
    auth.appId !==
      APP_ID ||
    auth.appName !==
      APP_NAME
  ) {
    throw new Error(
      'Server returned an authentication request for a different application.'
    );
  }

  console.log(
    '✓ Desktop private-key possession accepted'
  );

  return auth;
}

// ==================================================
// GET AUTH STATUS
// ==================================================

async function getAuthentication(
  authId: string
): Promise<AuthSession> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/${authId}`
    );

  if (!response.ok) {
    const message =
      await readErrorResponse(
        response
      );

    throw new Error(
      `Could not check sign-in status: ${message}`
    );
  }

  return response.json() as Promise<AuthSession>;
}

// ==================================================
// WAIT FOR PHONE APPROVAL
// ==================================================

async function waitForApproval(
  authId: string
): Promise<AuthSession> {
  while (true) {
    const session =
      await getAuthentication(
        authId
      );

    if (
      session.status ===
      'approved'
    ) {
      return session;
    }

    if (
      session.status ===
      'denied'
    ) {
      throw new Error(
        'Sign-in was denied on your phone.'
      );
    }

    if (
      session.status ===
      'expired'
    ) {
      throw new Error(
        'Sign-in request expired. Please try again.'
      );
    }

    process.stdout.write(
      '.'
    );

    await sleep(
      1000
    );
  }
}

// ==================================================
// DEMOAPP
// ==================================================

async function main() {
  try {
    console.clear();

    console.log('');
    console.log(
      '=============================='
    );

    console.log(
      '          DemoApp'
    );

    console.log(
      '=============================='
    );

    console.log('');

    console.log(
      'Sign in with Keyless'
    );

    console.log('');

    const identity =
      getDesktopIdentity();

    console.log(
      `Computer: ${identity.deviceName}`
    );

    console.log('');

    // ----------------------------------------------
    // DESKTOP AUTHENTICATION
    // ----------------------------------------------

    console.log(
      'Securing sign-in request...'
    );

    console.log('');

    const auth =
      await startAuthentication();

    console.log('');

    console.log(
      '✓ Secure sign-in request created'
    );

    console.log(
      `Auth ID: ${auth.authId}`
    );

    console.log('');

    // ----------------------------------------------
    // PHONE AUTHENTICATION
    // ----------------------------------------------

    console.log(
      'Check your phone and approve the DemoApp request.'
    );

    console.log('');

    console.log(
      'Waiting for approval'
    );

    const approved =
      await waitForApproval(
        auth.authId
      );

    console.log('');
    console.log('');

    // ----------------------------------------------
    // SUCCESS
    // ----------------------------------------------

    console.log(
      '✓ Identity verified'
    );

    console.log('');

    console.log(
      '=============================='
    );

    console.log(
      '   Welcome back, Mustafa'
    );

    console.log(
      '=============================='
    );

    console.log('');

    console.log(
      `Approved by Keyless at ${new Date(
        approved.approvedAt ??
          Date.now()
      ).toLocaleTimeString()}`
    );

    console.log('');
  } catch (error) {
    console.log('');
    console.log('');

    console.error(
      'DemoApp sign-in failed.'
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