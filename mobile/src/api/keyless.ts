import { KEYLESS_SERVER } from '../config/server';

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

  /*
   * Native app authentication:
   *   origin = null
   *
   * Web authentication:
   *   origin = the exact registered browser origin,
   *   for example http://localhost:4000
   */
  origin:
    | string
    | null;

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
// TRUSTED COMPUTER
// ==================================================
//
// This represents the server-side trusted-computer
// relationship.
//
// pairedAt is important because it acts as the
// version of this trust relationship.
//
// If the computer is revoked and later paired again,
// the new relationship receives a different pairedAt.
// ==================================================

export type ServerTrustedComputer = {
  credentialId: string;

  computerDeviceId: string;
  computerName: string;
  computerPublicKey: string;

  pairedAt: number;

  revokedAt:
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

  origin:
    | string
    | null;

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

  origin:
    | string
    | null;
};

export type ComputerRevocationResponse = {
  status: 'revoked';

  credentialId: string;

  computerDeviceId: string;
  computerName: string;

  pairedAt: number;
  revokedAt: number;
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
  publicKey: string,
  deviceName: string,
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
          publicKey,
          deviceName,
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
// GET SERVER TRUSTED COMPUTERS
// ==================================================
//
// The phone fetches the CURRENT relationship from
// the server before signing a revocation.
//
// This is important because we do not want the phone
// blindly signing stale local data.
//
// The server supplies:
//
//   computerDeviceId
//   computerPublicKey
//   pairedAt
//
// which are then cryptographically bound into the
// phone's revocation signature.
// ==================================================

export async function getTrustedComputers(
  credentialId: string,
  signal?: AbortSignal
): Promise<ServerTrustedComputer[]> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/trusted-computers/${encodeURIComponent(
        credentialId
      )}`,
      { signal }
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
// REVOKE TRUSTED COMPUTER
// ==================================================
//
// Before calling this function, the phone has already:
//
//   1. fetched the current server trust relationship
//   2. created the exact revocation context
//   3. signed that context using the phone private key
//
// Only:
//
//   credentialId
//   pairedAt
//   signature
//
// are sent in the request body.
//
// computerDeviceId is carried in the URL.
//
// The phone private key is NEVER transmitted.
// ==================================================

export async function revokeTrustedComputer(
  computerDeviceId: string,
  credentialId: string,
  pairedAt: number,
  signature: string
): Promise<ComputerRevocationResponse> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/trusted-computers/${encodeURIComponent(
        computerDeviceId
      )}/revoke`,
      {
        method: 'POST',

        headers: {
          'Content-Type':
            'application/json',
        },

        body: JSON.stringify({
          credentialId,
          pairedAt,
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
  credentialId: string,
  signal?: AbortSignal
): Promise<AuthSession[]> {
  const response =
    await fetch(
      `${KEYLESS_SERVER}/auth/pending/${encodeURIComponent(
        credentialId
      )}`,
      { signal }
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
// For a web request, that exact context includes the
// registered browser origin returned by the server.
//
// For a native app request, origin is null and the
// existing native signing format remains unchanged.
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
//   origin (for web requests)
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