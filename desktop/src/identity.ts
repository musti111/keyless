import {
  generateKeyPairSync,
  randomUUID,
} from 'crypto';

import {
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'fs';

import path from 'path';

export type DesktopIdentity = {
  deviceId: string;
  deviceName: string;
  publicKey: string;
};

const KEYLESS_FOLDER = path.join(
  process.cwd(),
  '.keyless'
);

const PRIVATE_KEY_FILE = path.join(
  KEYLESS_FOLDER,
  'desktop-private.pem'
);

const PUBLIC_KEY_FILE = path.join(
  KEYLESS_FOLDER,
  'desktop-public.pem'
);

const DEVICE_FILE = path.join(
  KEYLESS_FOLDER,
  'device.json'
);

function ensureKeylessFolder() {
  if (!existsSync(KEYLESS_FOLDER)) {
    mkdirSync(KEYLESS_FOLDER, {
      recursive: true,
    });
  }
}

export function createDesktopIdentity():
  DesktopIdentity {

  ensureKeylessFolder();

  if (
    existsSync(PRIVATE_KEY_FILE) &&
    existsSync(PUBLIC_KEY_FILE) &&
    existsSync(DEVICE_FILE)
  ) {
    return loadDesktopIdentity();
  }

  const {
    publicKey,
    privateKey,
  } = generateKeyPairSync('ed25519');

  const publicKeyPem = publicKey.export({
    type: 'spki',
    format: 'pem',
  }).toString();

  const privateKeyPem = privateKey.export({
    type: 'pkcs8',
    format: 'pem',
  }).toString();

  const device: DesktopIdentity = {
    deviceId: randomUUID(),
    deviceName: "Mustafa's PC",
    publicKey: publicKeyPem,
  };

  writeFileSync(
    PRIVATE_KEY_FILE,
    privateKeyPem,
    {
      encoding: 'utf8',
      mode: 0o600,
    }
  );

  writeFileSync(
    PUBLIC_KEY_FILE,
    publicKeyPem,
    'utf8'
  );

  writeFileSync(
    DEVICE_FILE,
    JSON.stringify(device, null, 2),
    'utf8'
  );

  return device;
}

export function loadDesktopIdentity():
  DesktopIdentity {

  if (!existsSync(DEVICE_FILE)) {
    throw new Error(
      'Desktop identity has not been created.'
    );
  }

  return JSON.parse(
    readFileSync(
      DEVICE_FILE,
      'utf8'
    )
  );
}