import * as SecureStore from 'expo-secure-store';
import * as Crypto from 'expo-crypto';

import nacl from 'tweetnacl';

import {
  fromByteArray,
  toByteArray,
} from 'base64-js';

// ==================================================
// SECURESTORE KEYS
// ==================================================
//
// Keep these names unchanged.
//
// Your existing Keyless phone identity is already
// stored under these keys. Changing them would make
// the app think the existing identity is missing.
// ==================================================

const PRIVATE_KEY_NAME =
  'keyless_private_key';

const PUBLIC_KEY_NAME =
  'keyless_public_key';

const CREDENTIAL_ID_NAME =
  'keyless_credential_id';

// ==================================================
// TYPES
// ==================================================

export type KeylessIdentity = {
  credentialId: string;
  publicKey: string;
};

export type SignedKeylessMessage = {
  credentialId: string;
  signature: string;
};

// ==================================================
// PAIRING CONTEXT
// ==================================================

export type PairingSigningContext = {
  pairingId: string;
  challenge: string;

  computerDeviceId: string;
  computerPublicKey: string;
};

// ==================================================
// AUTH APPROVAL CONTEXT
// ==================================================

export type AuthSigningContext = {
  authId: string;
  challenge: string;

  computerDeviceId: string;
  computerPublicKey: string;

  appId: string;
  appName: string;

  origin?:
    | string
    | null;
};

// ==================================================
// AUTH DENIAL CONTEXT
// ==================================================

export type AuthDenySigningContext = {
  authId: string;
  challenge: string;

  computerDeviceId: string;
  computerPublicKey: string;

  appId: string;
  appName: string;

  origin?:
    | string
    | null;
};

// ==================================================
// TRUSTED COMPUTER REVOCATION CONTEXT
// ==================================================
//
// Revocation is bound to one exact trusted-computer
// relationship.
//
// pairedAt is deliberately included.
//
// If the same computer is later paired again, the
// server creates a new pairedAt value. An old captured
// revocation signature therefore cannot simply be
// replayed against the newly paired relationship.
// ==================================================

export type ComputerRevocationSigningContext = {
  credentialId: string;

  computerDeviceId: string;
  computerPublicKey: string;

  pairedAt: number;
};

// ==================================================
// CREATE KEYLESS IDENTITY
// ==================================================

export async function createKeylessIdentity():
  Promise<KeylessIdentity> {
  /*
   * Never silently replace an existing identity.
   *
   * If the phone already contains a Keyless
   * credential, return the existing public identity.
   */

  const existingIdentity =
    await hasKeylessIdentity();

  if (existingIdentity) {
    return getKeylessIdentity();
  }

  /*
   * Ed25519 signing keypair.
   *
   * publicKey:
   * Safe to share with the Keyless backend.
   *
   * secretKey:
   * Must remain on the phone.
   */

  // Use Expo's native secure randomness explicitly: React Native may not
  // provide the browser random source that TweetNaCl auto-detects.
  const seed = await Crypto.getRandomBytesAsync(nacl.sign.seedLength);
  let keyPair: nacl.SignKeyPair;
  try {
    keyPair = nacl.sign.keyPair.fromSeed(seed);
  } finally {
    seed.fill(0);
  }

  const credentialId =
    Crypto.randomUUID();

  const publicKey =
    fromByteArray(
      keyPair.publicKey
    );

  const privateKey =
    fromByteArray(
      keyPair.secretKey
    );

  /*
   * Store private credential locally.
   *
   * The private key is NOT sent to the backend.
   */

  await SecureStore.setItemAsync(
    PRIVATE_KEY_NAME,
    privateKey
  );

  await SecureStore.setItemAsync(
    PUBLIC_KEY_NAME,
    publicKey
  );

  await SecureStore.setItemAsync(
    CREDENTIAL_ID_NAME,
    credentialId
  );

  return {
    credentialId,
    publicKey,
  };
}

// ==================================================
// CHECK FOR EXISTING IDENTITY
// ==================================================

export async function hasKeylessIdentity():
  Promise<boolean> {
  const [
    privateKey,
    publicKey,
    credentialId,
  ] = await Promise.all([
    SecureStore.getItemAsync(
      PRIVATE_KEY_NAME
    ),

    SecureStore.getItemAsync(
      PUBLIC_KEY_NAME
    ),

    SecureStore.getItemAsync(
      CREDENTIAL_ID_NAME
    ),
  ]);

  return Boolean(
    privateKey &&
    publicKey &&
    credentialId
  );
}

// ==================================================
// GET EXISTING IDENTITY
// ==================================================

export async function getKeylessIdentity():
  Promise<KeylessIdentity> {
  const [
    publicKey,
    credentialId,
  ] = await Promise.all([
    SecureStore.getItemAsync(
      PUBLIC_KEY_NAME
    ),

    SecureStore.getItemAsync(
      CREDENTIAL_ID_NAME
    ),
  ]);

  if (
    !publicKey ||
    !credentialId
  ) {
    throw new Error(
      'Keyless identity does not exist on this device.'
    );
  }

  return {
    credentialId,
    publicKey,
  };
}

// ==================================================
// LOAD PRIVATE SIGNING MATERIAL
// ==================================================

async function getSigningMaterial():
  Promise<{
    credentialId: string;
    privateKey: Uint8Array;
  }> {
  const [
    privateKeyBase64,
    credentialId,
  ] = await Promise.all([
    SecureStore.getItemAsync(
      PRIVATE_KEY_NAME
    ),

    SecureStore.getItemAsync(
      CREDENTIAL_ID_NAME
    ),
  ]);

  if (
    !privateKeyBase64 ||
    !credentialId
  ) {
    throw new Error(
      'Keyless private credential is missing from this device.'
    );
  }

  const privateKey =
    toByteArray(
      privateKeyBase64
    );

  if (
    privateKey.length !==
    nacl.sign.secretKeyLength
  ) {
    throw new Error(
      'Stored Keyless private credential is invalid.'
    );
  }

  return {
    credentialId,
    privateKey,
  };
}

// ==================================================
// SIGN UTF-8 MESSAGE
// ==================================================

async function signMessage(
  message: string
): Promise<SignedKeylessMessage> {
  const {
    credentialId,
    privateKey,
  } =
    await getSigningMaterial();

  const encoder =
    new TextEncoder();

  const messageBytes =
    encoder.encode(
      message
    );

  const signature =
    nacl.sign.detached(
      messageBytes,
      privateKey
    );

  return {
    credentialId,

    signature:
      fromByteArray(
        signature
      ),
  };
}

// ==================================================
// LEGACY RAW PAIRING CHALLENGE SIGNING
// ==================================================
//
// Kept for compatibility with older code.
//
// New pairing code should use signPairingContext()
// because it binds the signature to the entire
// pairing request rather than only the challenge.
// ==================================================

export async function signPairingChallenge(
  challenge: string
): Promise<SignedKeylessMessage> {
  if (!challenge) {
    throw new Error(
      'Pairing challenge is required.'
    );
  }

  return signMessage(
    challenge
  );
}

// ==================================================
// SIGN PAIRING CONTEXT
// ==================================================

export async function signPairingContext(
  context: PairingSigningContext
): Promise<SignedKeylessMessage> {
  const message =
    JSON.stringify({
      type:
        'keyless-pairing-v1',

      pairingId:
        context.pairingId,

      challenge:
        context.challenge,

      computerDeviceId:
        context.computerDeviceId,

      computerPublicKey:
        context.computerPublicKey,
    });

  return signMessage(
    message
  );
}

// ==================================================
// SIGN AUTH APPROVAL CONTEXT
// ==================================================
//
// This is what the phone signs when the user
// approves a DemoApp authentication request.
//
// The signature is bound to:
//
//   auth session
//   challenge
//   computer
//   paired desktop public key
//   application
//   website origin, when the request is for a web app
//
// The backend reconstructs this exact JSON message
// before verifying the Ed25519 signature.
// ==================================================

export async function signAuthContext(
  context: AuthSigningContext
): Promise<SignedKeylessMessage> {
  /*
   * Web authentication requests must bind the exact
   * registered website origin into the phone signature.
   *
   * Native application requests do not have an origin.
   * For those requests, keep the existing canonical
   * JSON byte-for-byte compatible with the original
   * DemoApp signing format.
   */

  const message =
    context.origin
      ? JSON.stringify({
          type:
            'keyless-auth-v1',

          authId:
            context.authId,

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

          origin:
            context.origin,
        })
      : JSON.stringify({
          type:
            'keyless-auth-v1',

          authId:
            context.authId,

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

  return signMessage(
    message
  );
}

// ==================================================
// SIGN AUTH DENIAL CONTEXT
// ==================================================
//
// A denial is also cryptographically authenticated.
//
// This means someone who steals:
//
//   authId
//   credentialId
//   device ID
//   public keys
//   database contents
//
// still cannot create a valid denial on behalf
// of the phone.
//
// The attacker would need the phone's PRIVATE key.
//
// Notice that this message is deliberately different
// from an approval message:
//
//   keyless-auth-v1
//
// versus:
//
//   keyless-auth-deny-v1
//
// and it explicitly contains:
//
//   action: 'deny'
//
// Therefore an approval signature cannot simply be
// reused as a denial signature.
// ==================================================

export async function signAuthDenyContext(
  context: AuthDenySigningContext
): Promise<SignedKeylessMessage> {
  /*
   * Denials for web requests are origin-bound too.
   *
   * Keep native application denial messages in their
   * original format when no web origin is present.
   */

  const message =
    context.origin
      ? JSON.stringify({
          type:
            'keyless-auth-deny-v1',

          authId:
            context.authId,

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

          origin:
            context.origin,

          action:
            'deny',
        })
      : JSON.stringify({
          type:
            'keyless-auth-deny-v1',

          authId:
            context.authId,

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

          action:
            'deny',
        });

  return signMessage(
    message
  );
}

// ==================================================
// SIGN TRUSTED COMPUTER REVOCATION
// ==================================================
//
// Revocation must come from the phone that owns the
// Keyless credential.
//
// Knowing only:
//
//   credentialId
//   computerDeviceId
//   computerPublicKey
//   pairedAt
//   database contents
//
// is NOT enough to revoke the computer.
//
// The requester must produce a valid Ed25519
// signature using the phone's private key.
//
// The backend reconstructs this exact JSON object
// in this exact field order before verification.
// ==================================================

export async function signComputerRevocationContext(
  context: ComputerRevocationSigningContext
): Promise<SignedKeylessMessage> {
  const {
    credentialId,
  } =
    await getSigningMaterial();

  /*
   * Prevent callers from asking this phone to sign
   * a revocation claiming to belong to a different
   * Keyless credential.
   */

  if (
    context.credentialId !==
    credentialId
  ) {
    throw new Error(
      'Trusted computer does not belong to this Keyless identity.'
    );
  }

  if (
    !context.computerDeviceId ||
    !context.computerPublicKey ||
    !Number.isFinite(
      context.pairedAt
    )
  ) {
    throw new Error(
      'Trusted computer revocation context is invalid.'
    );
  }

  const message =
    JSON.stringify({
      type:
        'keyless-computer-revoke-v1',

      credentialId:
        context.credentialId,

      computerDeviceId:
        context.computerDeviceId,

      computerPublicKey:
        context.computerPublicKey,

      pairedAt:
        context.pairedAt,

      action:
        'revoke',
    });

  return signMessage(
    message
  );
}