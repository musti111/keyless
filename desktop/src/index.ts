import {
  getOrCreateDesktopIdentity,
} from './identity';

import QRCode from 'qrcode';

const KEYLESS_SERVER =
  'http://localhost:3000';

async function main() {
  console.log('');
  console.log('Keyless Desktop');
  console.log('---------------');
  console.log('');

  /*
   * Load the existing desktop identity if one
   * already exists.
   *
   * This is important because revoking a trusted
   * computer should NOT destroy or regenerate the
   * computer's private key.
   *
   * If .keyless already exists, Keyless reuses:
   *
   *   device ID
   *   public key
   *   private key
   *
   * A new identity is created only if this computer
   * has never had a Keyless desktop identity before.
   */

  const identity =
    getOrCreateDesktopIdentity();

  console.log(
    'Desktop identity ready'
  );

  console.log(
    `Device name: ${identity.deviceName}`
  );

  console.log(
    `Device ID: ${identity.deviceId}`
  );

  console.log('');

  console.log(
    'Starting secure pairing request...'
  );

  const response =
    await fetch(
      `${KEYLESS_SERVER}/pairing/start`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify({
          computerDeviceId:
            identity.deviceId,

          computerName:
            identity.deviceName,

          computerPublicKey:
            identity.publicKey,
        }),
      }
    );

  if (!response.ok) {
    const errorText =
      await response.text();

    throw new Error(
      `Could not start pairing: ${errorText}`
    );
  }

  const pairing =
    await response.json();

  const qrPayload =
    JSON.stringify({
      type:
        'keyless-pairing',

      version:
        1,

      pairingId:
        pairing.pairingId,
    });

  console.log('');
  console.log(
    'Pairing request created'
  );

  console.log('');
  console.log(
    'Scan this QR code with Keyless:'
  );

  console.log('');

  const qrCode =
    await QRCode.toString(
      qrPayload,
      {
        type:
          'terminal',

        small:
          true,
      }
    );

  console.log(
    qrCode
  );

  console.log('');
  console.log(
    'Pairing ID:'
  );

  console.log(
    pairing.pairingId
  );

  console.log('');
  console.log(
    'This request expires in 5 minutes.'
  );

  console.log('');
}

main().catch(
  (error) => {
    console.error('');
    console.error(
      'Keyless Desktop error:'
    );

    console.error(
      error
    );
  }
);