import {
  getDesktopIdentity,
  signDesktopAuthProof,
} from './identity';

import {
  signAppProof,
} from './app-identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

const APP_ID =
  'demoapp';

const APP_NAME =
  'DemoApp';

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
// REQUEST APPLICATION PROOF CHALLENGE
// ==================================================

async function requestAppProof():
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
    const message =
      await readErrorResponse(
        response
      );

    throw new Error(
      `Could not request application proof: ${message}`
    );
  }

  const proof =
    await response.json() as AppProof;

  // ----------------------------------------------
  // SERVER CONTEXT CHECKS
  // ----------------------------------------------

  if (
    proof.appId !==
    APP_ID
  ) {
    throw new Error(
      'Server returned an application challenge for a different app ID.'
    );
  }

  if (
    proof.appName !==
    APP_NAME
  ) {
    throw new Error(
      'Server returned unexpected authoritative application metadata.'
    );
  }

  if (
    proof.computerDeviceId !==
    identity.deviceId
  ) {
    throw new Error(
      'Application challenge is bound to a different computer.'
    );
  }

  if (
    proof.computerPublicKey !==
    identity.publicKey
  ) {
    throw new Error(
      'Application challenge is bound to a different desktop public key.'
    );
  }

  return proof;
}

// ==================================================
// STEP 2
// PROVE DEMOAPP PRIVATE-KEY POSSESSION
// AND RECEIVE DESKTOP CHALLENGE
// ==================================================

async function requestDesktopProof():
  Promise<DesktopProof> {
  console.log(
    'Requesting one-time application challenge...'
  );

  const appProof =
    await requestAppProof();

  console.log(
    '✓ Application challenge received'
  );

  console.log(
    `App Proof ID: ${appProof.appProofId}`
  );

  console.log('');

  /*
   * DemoApp signs the exact challenge and
   * trusted-computer context returned by
   * the Keyless server.
   *
   * demoapp-private.pem never leaves
   * DemoApp's local storage.
   */

  console.log(
    'Proving DemoApp owns its private key...'
  );

  const signedAppProof =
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
    '✓ Application challenge signed'
  );

  console.log('');

  console.log(
    'Sending application private-key proof to Keyless...'
  );

  /*
   * /auth/proof/start no longer accepts
   * caller-chosen appId/appName.
   *
   * It accepts only:
   *
   * - the server-issued one-time app proof ID
   * - a signature from DemoApp's private key
   *
   * The server recovers the authoritative
   * application identity from its database.
   */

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
            signedAppProof.signature,
        }),
      }
    );

  if (!response.ok) {
    const message =
      await readErrorResponse(
        response
      );

    throw new Error(
      `Could not prove DemoApp identity: ${message}`
    );
  }

  const proof =
    await response.json() as DesktopProof;

  const identity =
    getDesktopIdentity();

  // ----------------------------------------------
  // DESKTOP PROOF CONTEXT CHECKS
  // ----------------------------------------------

  if (
    proof.appId !==
      APP_ID ||
    proof.appName !==
      APP_NAME
  ) {
    throw new Error(
      'Server returned a desktop proof for a different application.'
    );
  }

  if (
    proof.computerDeviceId !==
    identity.deviceId
  ) {
    throw new Error(
      'Server returned a desktop proof for a different computer.'
    );
  }

  if (
    proof.computerPublicKey !==
    identity.publicKey
  ) {
    throw new Error(
      'Server returned a desktop proof with a different desktop public key.'
    );
  }

  console.log(
    '✓ DemoApp private-key possession accepted'
  );

  return proof;
}

// ==================================================
// STEP 3
// START AUTH USING SIGNED DESKTOP PROOF
// ==================================================

async function startAuthentication():
  Promise<AuthSession> {
  const identity =
    getDesktopIdentity();

  console.log(
    'Securing application identity...'
  );

  console.log('');

  const proof =
    await requestDesktopProof();

  console.log('');

  console.log(
    '✓ Desktop challenge received'
  );

  console.log(
    `Desktop Proof ID: ${proof.proofId}`
  );

  console.log('');

  /*
   * Now that the application has authenticated,
   * the trusted computer must independently
   * prove possession of its own private key.
   */

  console.log(
    'Proving this computer owns its private key...'
  );

  const signedDesktopProof =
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

  console.log(
    'Sending desktop private-key proof to Keyless...'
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
            signedDesktopProof.signature,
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

  // ----------------------------------------------
  // AUTH SESSION SANITY CHECKS
  // ----------------------------------------------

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
    // APPLICATION + DESKTOP AUTHENTICATION
    // ----------------------------------------------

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