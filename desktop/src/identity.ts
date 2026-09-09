import * as fs from 'node:fs';
import * as path from 'node:path';

import {
  generateKeyPairSync,
  randomUUID,
  sign,
} from 'node:crypto';

// ==================================================
// PATHS
// ==================================================

const KEYLESS_DIRECTORY =
  path.join(
    process.cwd(),
    '.keyless'
  );

const PRIVATE_KEY_PATH =
  path.join(
    KEYLESS_DIRECTORY,
    'desktop-private.pem'
  );

const PUBLIC_KEY_PATH =
  path.join(
    KEYLESS_DIRECTORY,
    'desktop-public.pem'
  );

const DEVICE_PATH =
  path.join(
    KEYLESS_DIRECTORY,
    'device.json'
  );

// ==================================================
// TYPES
// ==================================================

export type DesktopIdentity = {
  deviceId: string;
  deviceName: string;
  publicKey: string;
};

export type DesktopAuthProofContext = {
  proofId: string;
  challenge: string;

  computerDeviceId: string;
  computerPublicKey: string;

  appId: string;
  appName: string;
};

export type SignedDesktopAuthProof = {
  computerDeviceId: string;
  signature: string;
};

// ==================================================
// DIRECTORY
// ==================================================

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
// CHECK WHETHER IDENTITY EXISTS
// ==================================================

function desktopIdentityExists():
  boolean {
  return (
    fs.existsSync(
      PRIVATE_KEY_PATH
    ) &&
    fs.existsSync(
      PUBLIC_KEY_PATH
    ) &&
    fs.existsSync(
      DEVICE_PATH
    )
  );
}

// ==================================================
// LOAD EXISTING IDENTITY
// ==================================================

function loadExistingIdentity():
  DesktopIdentity {
  const rawDevice =
    fs.readFileSync(
      DEVICE_PATH,
      'utf8'
    );

  const device =
    JSON.parse(
      rawDevice
    ) as DesktopIdentity;

  const publicKey =
    fs.readFileSync(
      PUBLIC_KEY_PATH,
      'utf8'
    );

  if (
    !device.deviceId ||
    !device.deviceName
  ) {
    throw new Error(
      'Keyless desktop device.json is invalid.'
    );
  }

  if (!publicKey) {
    throw new Error(
      'Keyless desktop public key is missing.'
    );
  }

  /*
   * device.json already contains the
   * public key, but the PEM file remains
   * the canonical copy.
   */
  return {
    deviceId:
      device.deviceId,

    deviceName:
      device.deviceName,

    publicKey,
  };
}

// ==================================================
// CREATE NEW DESKTOP IDENTITY
// ==================================================

function createDesktopIdentity():
  DesktopIdentity {
  ensureKeylessDirectory();

  const {
    publicKey,
    privateKey,
  } =
    generateKeyPairSync(
      'ed25519'
    );

  const publicKeyPem =
    publicKey
      .export({
        type: 'spki',
        format: 'pem',
      })
      .toString();

  const privateKeyPem =
    privateKey
      .export({
        type: 'pkcs8',
        format: 'pem',
      })
      .toString();

  const identity: DesktopIdentity = {
    deviceId:
      randomUUID(),

    deviceName:
      "Mustafa's PC",

    publicKey:
      publicKeyPem,
  };

  /*
   * IMPORTANT:
   *
   * The private key stays only on
   * this computer.
   *
   * It is never included in
   * device.json and is never sent
   * to the Keyless backend.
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

  fs.writeFileSync(
    DEVICE_PATH,
    JSON.stringify(
      identity,
      null,
      2
    ),
    {
      encoding: 'utf8',
    }
  );

  return identity;
}

// ==================================================
// GET OR CREATE DESKTOP IDENTITY
// ==================================================

export function getOrCreateDesktopIdentity():
  DesktopIdentity {
  ensureKeylessDirectory();

  if (
    desktopIdentityExists()
  ) {
    return loadExistingIdentity();
  }

  return createDesktopIdentity();
}

// ==================================================
// LOAD DESKTOP IDENTITY
// ==================================================

export function getDesktopIdentity():
  DesktopIdentity {
  if (
    !desktopIdentityExists()
  ) {
    throw new Error(
      'Keyless desktop identity does not exist. Pair this computer first.'
    );
  }

  return loadExistingIdentity();
}

// ==================================================
// CREATE DESKTOP AUTH PROOF MESSAGE
// ==================================================

export function createDesktopAuthProofMessage(
  context: DesktopAuthProofContext
): string {
  /*
   * Field order is intentional.
   *
   * The backend will rebuild this
   * exact JSON object in the exact
   * same order before verifying
   * the signature.
   */

  return JSON.stringify({
    type:
      'keyless-desktop-auth-proof-v1',

    proofId:
      context.proofId,

    challenge:
      context.challenge,

    computerDeviceId:
      context.computerDeviceId,

    computerPublicKey:
      context.computerPublicKey,

    appId:
      context.appId,

    appName:
      context.appName,
  });
}

// ==================================================
// SIGN DESKTOP AUTH PROOF
// ==================================================

export function signDesktopAuthProof(
  context: DesktopAuthProofContext
): SignedDesktopAuthProof {
  if (
    !fs.existsSync(
      PRIVATE_KEY_PATH
    )
  ) {
    throw new Error(
      'Keyless desktop private key is missing.'
    );
  }

  const identity =
    getDesktopIdentity();

  /*
   * Do not allow a caller to ask this
   * private key to sign a proof claiming
   * to belong to another computer.
   */

  if (
    context.computerDeviceId !==
    identity.deviceId
  ) {
    throw new Error(
      'Desktop proof device ID does not match this computer.'
    );
  }

  if (
    context.computerPublicKey !==
    identity.publicKey
  ) {
    throw new Error(
      'Desktop proof public key does not match this computer.'
    );
  }

  const privateKeyPem =
    fs.readFileSync(
      PRIVATE_KEY_PATH,
      'utf8'
    );

  const message =
    createDesktopAuthProofMessage(
      context
    );

  /*
   * Ed25519 signs the exact message.
   *
   * For Ed25519, Node's crypto.sign()
   * uses null as the digest algorithm.
   */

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
    computerDeviceId:
      identity.deviceId,

    signature:
      signature.toString(
        'base64'
      ),
  };
}

// ==================================================
// COMPATIBILITY ALIASES
// ==================================================

/*
 * These aliases keep older Keyless
 * desktop code compatible while we
 * upgrade the authentication flow.
 */

export const
  loadDesktopIdentity =
    getDesktopIdentity;

export const
  createOrLoadDesktopIdentity =
    getOrCreateDesktopIdentity;