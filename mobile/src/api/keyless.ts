const KEYLESS_SERVER =
  'http://10.0.2.2:3000';

// --------------------------------------------------
// PAIRING TYPES
// --------------------------------------------------

export type PairingSession = {
  pairingId: string;
  challenge: string;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  createdAt: number;
  expiresAt: number;

  status:
    | 'pending'
    | 'approved'
    | 'expired';

  credentialId?:
    | string
    | null;
};

// --------------------------------------------------
// AUTH TYPES
// --------------------------------------------------

export type AuthSession = {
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

// --------------------------------------------------
// REGISTER PHONE CREDENTIAL
// --------------------------------------------------

export async function registerCredential(
  input: {
    credentialId: string;
    publicKey: string;
    deviceName: string;
  }
) {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/credentials/register`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify(
          input
        ),
      }
    );

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      message
    );
  }

  return response.json();
}

// --------------------------------------------------
// GET PAIRING SESSION
// --------------------------------------------------

export async function getPairingSession(
  pairingId: string
): Promise<PairingSession> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/pairing/${pairingId}`
    );

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      message
    );
  }

  return response.json();
}

// --------------------------------------------------
// APPROVE PAIRING
// --------------------------------------------------

export async function approvePairing(
  pairingId: string,
  credentialId: string,
  signature: string
) {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/pairing/${pairingId}/approve`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify({
          credentialId,
          signature,
        }),
      }
    );

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      message
    );
  }

  return response.json();
}

// --------------------------------------------------
// GET PENDING SIGN-IN REQUESTS
// --------------------------------------------------

export async function getPendingAuthRequests(
  credentialId: string
): Promise<AuthSession[]> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/pending/${credentialId}`
    );

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      message
    );
  }

  return response.json();
}

// --------------------------------------------------
// GET ONE SIGN-IN REQUEST
// --------------------------------------------------

export async function getAuthSession(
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
      message
    );
  }

  return response.json();
}

// --------------------------------------------------
// APPROVE SIGN-IN REQUEST
// --------------------------------------------------

export async function approveAuthRequest(
  authId: string,
  credentialId: string,
  signature: string
) {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/${authId}/approve`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify({
          credentialId,
          signature,
        }),
      }
    );

  if (!response.ok) {
    const message =
      await response.text();

    throw new Error(
      message
    );
  }

  return response.json();
}