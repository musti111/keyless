import fs from 'node:fs';
import path from 'node:path';

import {
  generateKeyPairSync,
  sign,
} from 'node:crypto';

// ==================================================
// WEB APPLICATION IDENTITY
// ==================================================

const KEYLESS_DIRECTORY =
  path.join(
    process.cwd(),
    '.keyless'
  );

const PRIVATE_KEY_PATH =
  path.join(
    KEYLESS_DIRECTORY,
    'web-demo-private.pem'
  );

const PUBLIC_KEY_PATH =
  path.join(
    KEYLESS_DIRECTORY,
    'web-demo-public.pem'
  );

// ==================================================
// APPLICATION METADATA
// ==================================================

export const WEB_APP_ID =
  'web-demo';

export const WEB_APP_NAME =
  'Web Demo';

export const WEB_APP_ORIGIN =
  'http://localhost:4000';

// ==================================================
// TYPES
// ==================================================

export type WebAppIdentity = {
  appId: string;
  appName: string;
  origin: string;
  publicKey: string;
};

export type WebAppProofContext = {
  proofId: string;
  challenge: string;

  appId: string;

  computerDeviceId: string;
  computerPublicKey: string;

  origin: string;
};

export type SignedWebAppProof = {
  appId: string;
  signature: string;
};

// ==================================================
// HELPERS
// ==================================================

function identityExists():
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

function ensureKeylessDirectory() {
  if (
    !fs.existsSync(
      KEYLESS_DIRECTORY
    )
  ) {
    fs.mkdirSync(
      KEYLESS_DIRECTORY,
      {
        recursive: true,
      }
    );
  }
}

// ==================================================
// CREATE IDENTITY
// ==================================================

function createWebAppIdentity():
  WebAppIdentity {
  ensureKeylessDirectory();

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
      WEB_APP_ID,

    appName:
      WEB_APP_NAME,

    origin:
      WEB_APP_ORIGIN,

    publicKey:
      publicKeyPem,
  };
}

// ==================================================
// LOAD IDENTITY
// ==================================================

function loadWebAppIdentity():
  WebAppIdentity {
  if (
    !identityExists()
  ) {
    throw new Error(
      'Web Demo cryptographic identity does not exist.'
    );
  }

  const publicKey =
    fs.readFileSync(
      PUBLIC_KEY_PATH,
      'utf8'
    );

  return {
    appId:
      WEB_APP_ID,

    appName:
      WEB_APP_NAME,

    origin:
      WEB_APP_ORIGIN,

    publicKey,
  };
}

// ==================================================
// GET OR CREATE
// ==================================================

export function getOrCreateWebAppIdentity():
  WebAppIdentity {
  if (
    identityExists()
  ) {
    return loadWebAppIdentity();
  }

  return createWebAppIdentity();
}

// ==================================================
// GET EXISTING
// ==================================================

export function getWebAppIdentity():
  WebAppIdentity {
  return loadWebAppIdentity();
}

// ==================================================
// CANONICAL WEB APP PROOF MESSAGE
// ==================================================

export function createWebAppProofMessage(
  context:
    WebAppProofContext
): string {
  return JSON.stringify({
    type:
      'keyless-web-app-auth-proof-v1',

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

    origin:
      context.origin,
  });
}

// ==================================================
// SIGN WEB APP PROOF
// ==================================================

export function signWebAppProof(
  context:
    WebAppProofContext
): SignedWebAppProof {
  const identity =
    getWebAppIdentity();

  if (
    context.appId !==
    identity.appId
  ) {
    throw new Error(
      'Web application proof app ID does not match local identity.'
    );
  }

  if (
    context.origin !==
    identity.origin
  ) {
    throw new Error(
      'Web application proof origin does not match local identity.'
    );
  }

  const privateKeyPem =
    fs.readFileSync(
      PRIVATE_KEY_PATH,
      'utf8'
    );

  const message =
    createWebAppProofMessage(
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