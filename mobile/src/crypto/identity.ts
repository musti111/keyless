import * as Crypto from 'expo-crypto';
import * as SecureStore from 'expo-secure-store';
import nacl from 'tweetnacl';
import {
  fromByteArray,
  toByteArray,
} from 'base64-js';

const PRIVATE_KEY_NAME = 'keyless_private_key';
const PUBLIC_KEY_NAME = 'keyless_public_key';
const CREDENTIAL_ID_NAME = 'keyless_credential_id';

export type KeylessIdentity = {
  credentialId: string;
  publicKey: string;
};

export type SignedChallenge = {
  credentialId: string;
  signature: string;
};

function base64UrlToBytes(value: string): Uint8Array {
  let base64 = value
    .replace(/-/g, '+')
    .replace(/_/g, '/');

  const padding =
    '='.repeat((4 - (base64.length % 4)) % 4);

  base64 += padding;

  return toByteArray(base64);
}

export async function createKeylessIdentity():
  Promise<KeylessIdentity> {

  const seed = await Crypto.getRandomBytesAsync(32);

  const keyPair =
    nacl.sign.keyPair.fromSeed(seed);

  const publicKey =
    fromByteArray(keyPair.publicKey);

  const privateKey =
    fromByteArray(keyPair.secretKey);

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

export async function hasKeylessIdentity():
  Promise<boolean> {

  const privateKey =
    await SecureStore.getItemAsync(
      PRIVATE_KEY_NAME
    );

  return privateKey !== null;
}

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

  if (!privateKey || !credentialId) {
    throw new Error(
      'Keyless identity not found on this device.'
    );
  }

  const privateKeyBytes =
    toByteArray(privateKey);

  const challengeBytes =
    base64UrlToBytes(challenge);

  const signature =
    nacl.sign.detached(
      challengeBytes,
      privateKeyBytes
    );

  return {
    credentialId,
    signature: fromByteArray(signature),
  };
}