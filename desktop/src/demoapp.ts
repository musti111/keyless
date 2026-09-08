import fs from 'node:fs';
import path from 'node:path';

const KEYLESS_SERVER =
  'http://localhost:3000';

const APP_ID = 'demoapp';
const APP_NAME = 'DemoApp';

type DesktopDevice = {
  deviceId: string;
  deviceName: string;
  publicKey: string;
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

function loadDesktopDevice():
  DesktopDevice {
  const devicePath =
    path.join(
      process.cwd(),
      '.keyless',
      'device.json'
    );

  if (
    !fs.existsSync(
      devicePath
    )
  ) {
    throw new Error(
      `Desktop identity not found at ${devicePath}`
    );
  }

  const raw =
    fs.readFileSync(
      devicePath,
      'utf8'
    );

  const device =
    JSON.parse(
      raw
    ) as DesktopDevice;

  if (
    !device.deviceId ||
    !device.deviceName ||
    !device.publicKey
  ) {
    throw new Error(
      'Desktop device.json is missing required identity information.'
    );
  }

  return device;
}

async function startAuthentication(
  device: DesktopDevice
): Promise<AuthSession> {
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
          computerDeviceId:
            device.deviceId,

          computerPublicKey:
            device.publicKey,

          appId:
            APP_ID,

          appName:
            APP_NAME,
        }),
      }
    );

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      `Could not start sign-in: ${message}`
    );
  }

  return response.json() as Promise<AuthSession>;
}

async function getAuthentication(
  authId: string
): Promise<AuthSession> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/${authId}`
    );

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      `Could not check sign-in: ${message}`
    );
  }

  return response.json() as Promise<AuthSession>;
}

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

    await sleep(1000);
  }
}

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

    const device =
      loadDesktopDevice();

    console.log(
      `Computer: ${device.deviceName}`
    );

    console.log('');

    console.log(
      'Creating secure sign-in request...'
    );

    const auth =
      await startAuthentication(
        device
      );

    console.log('');
    console.log(
      '✓ Sign-in request created'
    );

    console.log('');
    console.log(
      `Auth ID: ${auth.authId}`
    );

    console.log('');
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