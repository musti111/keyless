import * as Crypto from 'expo-crypto';
import * as SecureStore from 'expo-secure-store';

import nacl from 'tweetnacl';

import {
  fromByteArray,
  toByteArray,
} from 'base64-js';

const PRIVATE_KEY_NAME =
  'keyless_private_key';

const PUBLIC_KEY_NAME =
  'keyless_public_key';

const CREDENTIAL_ID_NAME =
  'keyless_credential_id';

export type KeylessIdentity = {
  credentialId: string;
  publicKey: string;
};

export type SignedChallenge = {
  credentialId: string;
  signature: string;
};

export type PairingSigningContext = {
  pairingId: string;
  challenge: string;
  computerDeviceId: string;
  computerPublicKey: string;
};

export type AuthSigningContext = {
  authId: string;
  challenge: string;

  computerDeviceId: string;
  computerPublicKey: string;

  appId: string;
  appName: string;
};

function base64UrlToBytes(
  value: string
): Uint8Array {
  let base64 =
    value
      .replace(/-/g, '+')
      .replace(/_/g, '/');

  const padding =
    '='.repeat(
      (4 - (base64.length % 4)) % 4
    );

  base64 += padding;

  return toByteArray(base64);
}

function utf8ToBytes(
  value: string
): Uint8Array {
  return new TextEncoder().encode(
    value
  );
}

// --------------------------------------------------
// PAIRING SIGNING MESSAGE
// --------------------------------------------------

function createPairingMessage(
  context: PairingSigningContext
): string {
  return JSON.stringify({
    type: 'keyless-pairing-v1',

    pairingId:
      context.pairingId,

    challenge:
      context.challenge,

    computerDeviceId:
      context.computerDeviceId,

    computerPublicKey:
      context.computerPublicKey,
  });
}

// --------------------------------------------------
// AUTH SIGNING MESSAGE
// --------------------------------------------------

function createAuthMessage(
  context: AuthSigningContext
): string {
  return JSON.stringify({
    type: 'keyless-auth-v1',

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
}

// --------------------------------------------------
// CREATE IDENTITY
// --------------------------------------------------

export async function createKeylessIdentity():
  Promise<KeylessIdentity> {
  const seed =
    await Crypto.getRandomBytesAsync(
      32
    );

  const keyPair =
    nacl.sign.keyPair.fromSeed(
      seed
    );

  const publicKey =
    fromByteArray(
      keyPair.publicKey
    );

  const privateKey =
    fromByteArray(
      keyPair.secretKey
    );

  const credentialId =
    Crypto.randomUUID();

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

// --------------------------------------------------
// LOAD EXISTING IDENTITY
// --------------------------------------------------

export async function getKeylessIdentity():
  Promise<KeylessIdentity | null> {
  const credentialId =
    await SecureStore.getItemAsync(
      CREDENTIAL_ID_NAME
    );

  const publicKey =
    await SecureStore.getItemAsync(
      PUBLIC_KEY_NAME
    );

  const privateKey =
    await SecureStore.getItemAsync(
      PRIVATE_KEY_NAME
    );

  if (
    !credentialId ||
    !publicKey ||
    !privateKey
  ) {
    return null;
  }

  return {
    credentialId,
    publicKey,
  };
}

// --------------------------------------------------
// CHECK IDENTITY
// --------------------------------------------------

export async function hasKeylessIdentity():
  Promise<boolean> {
  const identity =
    await getKeylessIdentity();

  return identity !== null;
}

// --------------------------------------------------
// OLD CHALLENGE-ONLY PAIRING SIGNING
// --------------------------------------------------

export async function signPairingChallenge(
  challenge: string
): Promise<SignedChallenge> {
  const privateKey =
    await SecureStore.getItemAsync(
      PRIVATE_KEY_NAME
    );

  const credentialId =
    await SecureStore.getItemAsync(
      CREDENTIAL_ID_NAME
    );

  if (
    !privateKey ||
    !credentialId
  ) {
    throw new Error(
      'Keyless identity not found on this device.'
    );
  }

  const privateKeyBytes =
    toByteArray(
      privateKey
    );

  const challengeBytes =
    base64UrlToBytes(
      challenge
    );

  const signature =
    nacl.sign.detached(
      challengeBytes,
      privateKeyBytes
    );

  return {
    credentialId,

    signature:
      fromByteArray(
        signature
      ),
  };
}

// --------------------------------------------------
// CONTEXT-BOUND PAIRING SIGNING
// --------------------------------------------------

export async function signPairingContext(
  context: PairingSigningContext
): Promise<SignedChallenge> {
  const privateKey =
    await SecureStore.getItemAsync(
      PRIVATE_KEY_NAME
    );

  const credentialId =
    await SecureStore.getItemAsync(
      CREDENTIAL_ID_NAME
    );

  if (
    !privateKey ||
    !credentialId
  ) {
    throw new Error(
      'Keyless identity not found on this device.'
    );
  }

  const privateKeyBytes =
    toByteArray(
      privateKey
    );

  const pairingMessage =
    createPairingMessage(
      context
    );

  const messageBytes =
    utf8ToBytes(
      pairingMessage
    );

  const signature =
    nacl.sign.detached(
      messageBytes,
      privateKeyBytes
    );

  return {
    credentialId,

    signature:
      fromByteArray(
        signature
      ),
  };
}

// --------------------------------------------------
// CONTEXT-BOUND AUTHENTICATION SIGNING
// --------------------------------------------------

export async function signAuthContext(
  context: AuthSigningContext
): Promise<SignedChallenge> {
  const privateKey =
    await SecureStore.getItemAsync(
      PRIVATE_KEY_NAME
    );

  const credentialId =
    await SecureStore.getItemAsync(
      CREDENTIAL_ID_NAME
    );

  if (
    !privateKey ||
    !credentialId
  ) {
    throw new Error(
      'Keyless identity not found on this device.'
    );
  }

  const privateKeyBytes =
    toByteArray(
      privateKey
    );

  const authMessage =
    createAuthMessage(
      context
    );

  const messageBytes =
    utf8ToBytes(
      authMessage
    );

  const signature =
    nacl.sign.detached(
      messageBytes,
      privateKeyBytes
    );

  return {
    credentialId,

    signature:
      fromByteArray(
        signature
      ),
  };
}