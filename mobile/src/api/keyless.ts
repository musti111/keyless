const KEYLESS_SERVER =
  'http://10.0.2.2:3000';

// ==================================================
// TYPES
// ==================================================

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

  credentialId:
    | string
    | null;
};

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

// ==================================================
// RESPONSE TYPES
// ==================================================

export type CredentialRegistrationResponse = {
  status: 'registered';
  credentialId: string;
};

export type PairingApprovalResponse = {
  status: 'approved';

  pairingId: string;

  computerDeviceId: string;
  computerName: string;

  credentialId: string;
};

export type AuthApprovalResponse = {
  status: 'approved';

  authId: string;
  credentialId: string;

  computerDeviceId: string;
  computerName: string;

  appId: string;
  appName: string;

  approvedAt: number;
};

export type AuthDenialResponse = {
  status: 'denied';

  authId: string;
  credentialId: string;

  computerDeviceId: string;
  computerName: string;

  appId: string;
  appName: string;
};

// ==================================================
// ERROR HELPER
// ==================================================

async function getErrorMessage(
  response: Response
): Promise<string> {
  try {
    const body =
      await response.json();

    if (
      body &&
      typeof body.error === 'string'
    ) {
      return body.error;
    }

    return `Keyless request failed with status ${response.status}`;
  } catch {
    return `Keyless request failed with status ${response.status}`;
  }
}

// ==================================================
// REGISTER PHONE CREDENTIAL
// ==================================================

export async function registerCredential(
  input: {
    credentialId: string;
    publicKey: string;
    deviceName: string;
  }
): Promise<CredentialRegistrationResponse> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/credentials/register`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify({
          credentialId:
            input.credentialId,

          publicKey:
            input.publicKey,

          deviceName:
            input.deviceName,
        }),
      }
    );

  if (!response.ok) {
    throw new Error(
      await getErrorMessage(
        response
      )
    );
  }

  return response.json();
}

// ==================================================
// GET PAIRING SESSION
// ==================================================

export async function getPairingSession(
  pairingId: string
): Promise<PairingSession> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/pairing/${encodeURIComponent(
        pairingId
      )}`
    );

  if (!response.ok) {
    throw new Error(
      await getErrorMessage(
        response
      )
    );
  }

  return response.json();
}

// ==================================================
// APPROVE PAIRING
// ==================================================

export async function approvePairing(
  pairingId: string,
  credentialId: string,
  signature: string
): Promise<PairingApprovalResponse> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/pairing/${encodeURIComponent(
        pairingId
      )}/approve`,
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
    throw new Error(
      await getErrorMessage(
        response
      )
    );
  }

  return response.json();
}

// ==================================================
// GET PENDING AUTH REQUESTS
// ==================================================

export async function getPendingAuthRequests(
  credentialId: string
): Promise<AuthSession[]> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/pending/${encodeURIComponent(
        credentialId
      )}`
    );

  if (!response.ok) {
    throw new Error(
      await getErrorMessage(
        response
      )
    );
  }

  return response.json();
}

// ==================================================
// GET ONE AUTH SESSION
// ==================================================

export async function getAuthSession(
  authId: string
): Promise<AuthSession> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/${encodeURIComponent(
        authId
      )}`
    );

  if (!response.ok) {
    throw new Error(
      await getErrorMessage(
        response
      )
    );
  }

  return response.json();
}

// ==================================================
// APPROVE AUTH REQUEST
// ==================================================
//
// The phone has already:
//
//   1. shown the request to the user
//   2. performed device authentication
//   3. signed the exact auth context
//
// Only the credential ID and resulting signature
// are sent to the server.
//
// The private key never leaves the phone.
// ==================================================

export async function approveAuthRequest(
  authId: string,
  credentialId: string,
  signature: string
): Promise<AuthApprovalResponse> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/${encodeURIComponent(
        authId
      )}/approve`,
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
    throw new Error(
      await getErrorMessage(
        response
      )
    );
  }

  return response.json();
}

// ==================================================
// DENY AUTH REQUEST
// ==================================================
//
// Denial is also cryptographically authenticated.
//
// The phone signs:
//
//   keyless-auth-deny-v1
//
// including:
//
//   authId
//   challenge
//   computerDeviceId
//   computerPublicKey
//   appId
//   appName
//   action: deny
//
// The server verifies that signature using the
// phone's registered PUBLIC key.
//
// The phone's private key is never transmitted.
// ==================================================

export async function denyAuthRequest(
  authId: string,
  credentialId: string,
  signature: string
): Promise<AuthDenialResponse> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/${encodeURIComponent(
        authId
      )}/deny`,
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
    throw new Error(
      await getErrorMessage(
        response
      )
    );
  }

  return response.json();
}