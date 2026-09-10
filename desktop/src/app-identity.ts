import fs from 'node:fs';
import path from 'node:path';

import {
  generateKeyPairSync,
  sign,
} from 'node:crypto';

// ==================================================
// DEMOAPP IDENTITY LOCATION
// ==================================================

/*
 * DemoApp has its own cryptographic identity.
 *
 * This is separate from:
 *
 * - the phone identity
 * - the trusted desktop identity
 *
 * The application private key must never be sent
 * to the Keyless server or stored in its database.
 *
 * We keep it inside desktop/.keyless/, which is
 * already ignored by Git.
 */

const KEYLESS_DIRECTORY =
  path.join(
    process.cwd(),
    '.keyless'
  );

const APP_DIRECTORY =
  path.join(
    KEYLESS_DIRECTORY,
    'apps',
    'demoapp'
  );

const PRIVATE_KEY_PATH =
  path.join(
    APP_DIRECTORY,
    'demoapp-private.pem'
  );

const PUBLIC_KEY_PATH =
  path.join(
    APP_DIRECTORY,
    'demoapp-public.pem'
  );

// ==================================================
// TYPES
// ==================================================

export type AppIdentity = {
  appId: string;
  appName: string;
  publicKey: string;
};

export type AppProofSigningContext = {
  proofId: string;
  challenge: string;

  appId: string;

  computerDeviceId: string;
  computerPublicKey: string;
};

export type SignedAppProof = {
  appId: string;
  signature: string;
};

// ==================================================
// CONSTANTS
// ==================================================

const APP_ID =
  'demoapp';

const APP_NAME =
  'DemoApp';

// ==================================================
// HELPERS
// ==================================================

function appIdentityExists():
  boolean {
  return (
    fs.existsSync(
      PRIVATE_KEY_PATH
    ) &&
    fs.existsSync(
      PUBLIC_KEY_PATH
    )
  );
}

function ensureDirectory() {
  if (
    !fs.existsSync(
      APP_DIRECTORY
    )
  ) {
    fs.mkdirSync(
      APP_DIRECTORY,
      {
        recursive: true,
      }
    );
  }
}

// ==================================================
// CREATE APP IDENTITY
// ==================================================

function createAppIdentity():
  AppIdentity {
  ensureDirectory();

  const {
    publicKey,
    privateKey,
  } =
    generateKeyPairSync(
      'ed25519'
    );

  const publicKeyPem =
    publicKey.export({
      type: 'spki',
      format: 'pem',
    }).toString();

  const privateKeyPem =
    privateKey.export({
      type: 'pkcs8',
      format: 'pem',
    }).toString();

  /*
   * Private application key stays local.
   *
   * Mode 0600 restricts access on platforms
   * that honour POSIX-style permissions.
   */
  fs.writeFileSync(
    PRIVATE_KEY_PATH,
    privateKeyPem,
    {
      encoding: 'utf8',
      mode: 0o600,
    }
  );

  fs.writeFileSync(
    PUBLIC_KEY_PATH,
    publicKeyPem,
    {
      encoding: 'utf8',
    }
  );

  return {
    appId:
      APP_ID,

    appName:
      APP_NAME,

    publicKey:
      publicKeyPem,
  };
}

// ==================================================
// LOAD APP IDENTITY
// ==================================================

function loadAppIdentity():
  AppIdentity {
  if (
    !appIdentityExists()
  ) {
    throw new Error(
      'DemoApp cryptographic identity does not exist.'
    );
  }

  const publicKey =
    fs.readFileSync(
      PUBLIC_KEY_PATH,
      'utf8'
    );

  return {
    appId:
      APP_ID,

    appName:
      APP_NAME,

    publicKey,
  };
}

// ==================================================
// GET OR CREATE APP IDENTITY
// ==================================================

export function getOrCreateAppIdentity():
  AppIdentity {
  if (
    appIdentityExists()
  ) {
    return loadAppIdentity();
  }

  return createAppIdentity();
}

// ==================================================
// GET EXISTING APP IDENTITY
// ==================================================

export function getAppIdentity():
  AppIdentity {
  return loadAppIdentity();
}

// ==================================================
// CANONICAL APP PROOF MESSAGE
// ==================================================

export function createAppProofMessage(
  context:
    AppProofSigningContext
): string {
  return JSON.stringify({
    type:
      'keyless-app-auth-proof-v1',

    proofId:
      context.proofId,

    challenge:
      context.challenge,

    appId:
      context.appId,

    computerDeviceId:
      context.computerDeviceId,

    computerPublicKey:
      context.computerPublicKey,
  });
}

// ==================================================
// SIGN APP PROOF
// ==================================================

export function signAppProof(
  context:
    AppProofSigningContext
): SignedAppProof {
  const identity =
    getAppIdentity();

  if (
    context.appId !==
    identity.appId
  ) {
    throw new Error(
      'Application proof app ID does not match the local DemoApp identity.'
    );
  }

  const privateKeyPem =
    fs.readFileSync(
      PRIVATE_KEY_PATH,
      'utf8'
    );

  const message =
    createAppProofMessage(
      context
    );

  const signature =
    sign(
      null,

      Buffer.from(
        message,
        'utf8'
      ),

      privateKeyPem
    );

  return {
    appId:
      identity.appId,

    signature:
      signature.toString(
        'base64'
      ),
  };
}