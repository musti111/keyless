const KEYLESS_SERVER =
  'http://10.0.2.2:3000';

export type RegisterCredentialRequest = {
  credentialId: string;
  publicKey: string;
  deviceName: string;
};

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
};

export async function registerCredential(
  credential: RegisterCredentialRequest
) {
  const response = await fetch(
    `${KEYLESS_SERVER}/credentials/register`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(credential),
    }
  );

  if (!response.ok) {
    throw new Error(
      await response.text()
    );
  }

  return response.json();
}

export async function getPairingSession(
  pairingId: string
): Promise<PairingSession> {

  const response = await fetch(
    `${KEYLESS_SERVER}/pairing/${pairingId}`
  );

  if (!response.ok) {
    throw new Error(
      await response.text()
    );
  }

  return response.json();
}

export async function approvePairing(
  pairingId: string,
  credentialId: string,
  signature: string
) {
  const response = await fetch(
    `${KEYLESS_SERVER}/pairing/${pairingId}/approve`,
    {
      method: 'POST',

      headers: {
        'Content-Type': 'application/json',
      },

      body: JSON.stringify({
        credentialId,
        signature,
      }),
    }
  );

  if (!response.ok) {
    throw new Error(
      await response.text()
    );
  }

  return response.json();
}