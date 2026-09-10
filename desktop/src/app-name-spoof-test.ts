import {
  getDesktopIdentity,
} from './identity';

const KEYLESS_SERVER =
  'http://localhost:3000';

const REAL_APP_ID =
  'demoapp';

const FAKE_APP_NAME =
  'Commonwealth Bank';

// ==================================================
// TYPES
// ==================================================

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

// ==================================================
// MAIN TEST
// ==================================================

async function main() {
  try {
    console.clear();

    console.log('');
    console.log(
      'Keyless Application Name Spoof Test'
    );
    console.log(
      '-----------------------------------'
    );
    console.log('');

    const identity =
      getDesktopIdentity();

    console.log(
      `Trusted computer: ${identity.deviceName}`
    );

    console.log(
      `Real app ID: ${REAL_APP_ID}`
    );

    console.log(
      `Attacker-supplied app name: ${FAKE_APP_NAME}`
    );

    console.log('');

    console.log(
      'Sending spoofed application metadata...'
    );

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
            computerDeviceId:
              identity.deviceId,

            computerPublicKey:
              identity.publicKey,

            appId:
              REAL_APP_ID,

            /*
             * This is deliberately false.
             *
             * The Keyless server should ignore
             * this caller-controlled display name.
             */
            appName:
              FAKE_APP_NAME,
          }),
        }
      );

    const text =
      await response.text();

    if (!response.ok) {
      throw new Error(
        `Server rejected request unexpectedly.\nHTTP ${response.status}\n${text}`
      );
    }

    const proof =
      JSON.parse(
        text
      ) as DesktopProof;

    console.log('');
    console.log(
      'Server accepted the registered app ID.'
    );

    console.log(
      `Server returned app ID: ${proof.appId}`
    );

    console.log(
      `Server returned app name: ${proof.appName}`
    );

    console.log('');

    if (
      proof.appId !==
      REAL_APP_ID
    ) {
      throw new Error(
        'FAIL: Server returned the wrong application ID.'
      );
    }

    if (
      proof.appName ===
      FAKE_APP_NAME
    ) {
      throw new Error(
        'FAIL: Server trusted the attacker-supplied application name.'
      );
    }

    if (
      proof.appName !==
      'DemoApp'
    ) {
      throw new Error(
        `FAIL: Expected authoritative app name "DemoApp", received "${proof.appName}".`
      );
    }

    console.log(
      '✓ SPOOFED APPLICATION NAME REJECTED'
    );

    console.log('');

    console.log(
      'The caller claimed to be Commonwealth Bank,'
    );

    console.log(
      'but Keyless replaced that value with the'
    );

    console.log(
      'server-registered identity: DemoApp.'
    );

    console.log('');

    console.log(
      '✓ APPLICATION NAME BINDING PASSED'
    );

    console.log('');
  } catch (error) {
    console.log('');

    console.error(
      'Application name spoof test failed.'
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