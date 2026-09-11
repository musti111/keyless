import express from 'express';
import cors from 'cors';
import crypto from 'node:crypto';
import nacl from 'tweetnacl';

import { db } from './database';

const app = express();

const PORT = 3000;

const PAIRING_TTL_MS =
  5 * 60 * 1000;

const AUTH_TTL_MS =
  2 * 60 * 1000;

const APP_PROOF_TTL_MS =
  60 * 1000;

const DESKTOP_PROOF_TTL_MS =
  60 * 1000;

app.use(cors());
app.use(express.json());

// ==================================================
// TYPES
// ==================================================

type PairingStatus =
  | 'pending'
  | 'approved'
  | 'expired';

type AuthStatus =
  | 'pending'
  | 'approved'
  | 'denied'
  | 'expired';

type AppProofStatus =
  | 'pending'
  | 'used'
  | 'expired';

type DesktopProofStatus =
  | 'pending'
  | 'used'
  | 'expired';

type CredentialRow = {
  credential_id: string;
  public_key: string;
  device_name: string;
  created_at: number;
};

type RegisteredAppRow = {
  app_id: string;
  app_name: string;
  app_type:
    | 'native'
    | 'web'
    | 'test';

  app_public_key:
    | string
    | null;

  created_at: number;

  disabled_at:
    | number
    | null;
};

type TrustedComputerRow = {
  credential_id: string;
  computer_device_id: string;
  computer_name: string;
  computer_public_key: string;
  paired_at: number;
  revoked_at: number | null;
};

type PairingSessionRow = {
  pairing_id: string;
  challenge: string;

  computer_device_id: string;
  computer_name: string;
  computer_public_key: string;

  created_at: number;
  expires_at: number;

  status: PairingStatus;

  credential_id:
    | string
    | null;
};

type AuthSessionRow = {
  approval_signature?: string | null;
  auth_id: string;
  challenge: string;

  credential_id: string;
  computer_device_id: string;

  app_id: string;
  app_name: string;

  origin:
    | string
    | null;

  created_at: number;
  expires_at: number;

  status: AuthStatus;

  approved_at:
    | number
    | null;
};

type AppAuthProofRow = {
  app_proof_id: string;
  challenge: string;

  credential_id: string;

  computer_device_id: string;
  computer_public_key: string;

  app_id: string;

  origin:
    | string
    | null;

  created_at: number;
  expires_at: number;

  status: AppProofStatus;

  used_at:
    | number
    | null;
};

type DesktopAuthProofRow = {
  proof_id: string;
  challenge: string;

  credential_id: string;

  computer_device_id: string;
  computer_public_key: string;

  app_id: string;
  app_name: string;

  origin:
    | string
    | null;

  created_at: number;
  expires_at: number;

  status: DesktopProofStatus;

  used_at:
    | number
    | null;
};

// ==================================================
// PAIRING HELPERS
// ==================================================

function toPairingSession(
  row: PairingSessionRow
) {
  return {
    pairingId:
      row.pairing_id,

    challenge:
      row.challenge,

    computerDeviceId:
      row.computer_device_id,

    computerName:
      row.computer_name,

    computerPublicKey:
      row.computer_public_key,

    createdAt:
      row.created_at,

    expiresAt:
      row.expires_at,

    status:
      row.status,

    credentialId:
      row.credential_id,
  };
}

function createPairingMessage(
  session: PairingSessionRow
): string {
  return JSON.stringify({
    type:
      'keyless-pairing-v1',

    pairingId:
      session.pairing_id,

    challenge:
      session.challenge,

    computerDeviceId:
      session.computer_device_id,

    computerPublicKey:
      session.computer_public_key,
  });
}

function getPairingSession(
  pairingId: string
):
  | PairingSessionRow
  | undefined {
  return db
    .prepare(`
      SELECT
        pairing_id,
        challenge,
        computer_device_id,
        computer_name,
        computer_public_key,
        created_at,
        expires_at,
        status,
        credential_id
      FROM pairing_sessions
      WHERE pairing_id = ?
    `)
    .get(
      pairingId
    ) as
    | PairingSessionRow
    | undefined;
}

function expirePairingIfNeeded(
  session: PairingSessionRow
): PairingSessionRow {
  if (
    session.status ===
      'pending' &&
    Date.now() >
      session.expires_at
  ) {
    db.prepare(`
      UPDATE pairing_sessions
      SET status = 'expired'
      WHERE pairing_id = ?
        AND status = 'pending'
    `).run(
      session.pairing_id
    );

    return {
      ...session,
      status: 'expired',
    };
  }

  return session;
}

// ==================================================
// AUTH HELPERS
// ==================================================

function getAuthSession(
  authId: string
):
  | AuthSessionRow
  | undefined {
  return db
    .prepare(`
      SELECT
        auth_id,
        challenge,
        credential_id,
        computer_device_id,
        app_id,
        app_name,
        origin,
        created_at,
        expires_at,
        status,
        approved_at,
        approval_signature
      FROM auth_sessions
      WHERE auth_id = ?
    `)
    .get(
      authId
    ) as
    | AuthSessionRow
    | undefined;
}

function expireAuthIfNeeded(
  session: AuthSessionRow
): AuthSessionRow {
  if (
    session.status ===
      'pending' &&
    Date.now() >
      session.expires_at
  ) {
    db.prepare(`
      UPDATE auth_sessions
      SET status = 'expired'
      WHERE auth_id = ?
        AND status = 'pending'
    `).run(
      session.auth_id
    );

    return {
      ...session,
      status: 'expired',
    };
  }

  return session;
}

function createAuthMessage(
  session: AuthSessionRow,
  computerPublicKey: string
): string {
  if (session.origin) {
    return JSON.stringify({
      type:
        'keyless-auth-v1',

      authId:
        session.auth_id,

      challenge:
        session.challenge,

      computerDeviceId:
        session.computer_device_id,

      computerPublicKey,

      appId:
        session.app_id,

      appName:
        session.app_name,

      origin:
        session.origin,
    });
  }

  /*
   * Keep the existing native-app canonical message
   * byte-for-byte compatible.
   */
  return JSON.stringify({
    type:
      'keyless-auth-v1',

    authId:
      session.auth_id,

    challenge:
      session.challenge,

    computerDeviceId:
      session.computer_device_id,

    computerPublicKey,

    appId:
      session.app_id,

    appName:
      session.app_name,
  });
}

function createAuthDenyMessage(
  session: AuthSessionRow,
  computerPublicKey: string
): string {
  if (session.origin) {
    return JSON.stringify({
      type:
        'keyless-auth-deny-v1',

      authId:
        session.auth_id,

      challenge:
        session.challenge,

      computerDeviceId:
        session.computer_device_id,

      computerPublicKey,

      appId:
        session.app_id,

      appName:
        session.app_name,

      origin:
        session.origin,

      action:
        'deny',
    });
  }

  /*
   * Keep the existing native-app canonical message
   * byte-for-byte compatible.
   */
  return JSON.stringify({
    type:
      'keyless-auth-deny-v1',

    authId:
      session.auth_id,

    challenge:
      session.challenge,

    computerDeviceId:
      session.computer_device_id,

    computerPublicKey,

    appId:
      session.app_id,

    appName:
      session.app_name,

    action:
      'deny',
  });
}

function createComputerRevocationMessage(
  trustedComputer: TrustedComputerRow
): string {
  return JSON.stringify({
    type:
      'keyless-computer-revoke-v1',

    credentialId:
      trustedComputer.credential_id,

    computerDeviceId:
      trustedComputer.computer_device_id,

    computerPublicKey:
      trustedComputer.computer_public_key,

    pairedAt:
      trustedComputer.paired_at,

    action:
      'revoke',
  });
}

// ==================================================
// APPLICATION PROOF HELPERS
// ==================================================

function getRegisteredApp(
  appId: string
):
  | RegisteredAppRow
  | undefined {
  return db
    .prepare(`
      SELECT
        app_id,
        app_name,
        app_type,
        app_public_key,
        created_at,
        disabled_at
      FROM registered_apps
      WHERE app_id = ?
        AND disabled_at IS NULL
    `)
    .get(
      appId
    ) as
    | RegisteredAppRow
    | undefined;
}

function getAppAuthProof(
  appProofId: string
):
  | AppAuthProofRow
  | undefined {
  return db
    .prepare(`
      SELECT
        app_proof_id,
        challenge,
        credential_id,
        computer_device_id,
        computer_public_key,
        app_id,
        origin,
        created_at,
        expires_at,
        status,
        used_at
      FROM app_auth_proofs
      WHERE app_proof_id = ?
    `)
    .get(
      appProofId
    ) as
    | AppAuthProofRow
    | undefined;
}

function expireAppProofIfNeeded(
  proof: AppAuthProofRow
): AppAuthProofRow {
  if (
    proof.status ===
      'pending' &&
    Date.now() >
      proof.expires_at
  ) {
    db.prepare(`
      UPDATE app_auth_proofs
      SET status = 'expired'
      WHERE app_proof_id = ?
        AND status = 'pending'
    `).run(
      proof.app_proof_id
    );

    return {
      ...proof,
      status: 'expired',
    };
  }

  return proof;
}

function createAppAuthProofMessage(
  proof: AppAuthProofRow
): string {
  if (proof.origin) {
    return JSON.stringify({
      type:
        'keyless-web-app-auth-proof-v1',

      proofId:
        proof.app_proof_id,

      challenge:
        proof.challenge,

      appId:
        proof.app_id,

      computerDeviceId:
        proof.computer_device_id,

      computerPublicKey:
        proof.computer_public_key,

      origin:
        proof.origin,
    });
  }

  /*
   * Native applications keep the original message
   * format so existing DemoApp signatures remain valid.
   */
  return JSON.stringify({
    type:
      'keyless-app-auth-proof-v1',

    proofId:
      proof.app_proof_id,

    challenge:
      proof.challenge,

    appId:
      proof.app_id,

    computerDeviceId:
      proof.computer_device_id,

    computerPublicKey:
      proof.computer_public_key,
  });
}

function verifyAppProofSignature(
  proof: AppAuthProofRow,
  registeredApp: RegisteredAppRow,
  signature: string
): boolean {
  if (
    !registeredApp.app_public_key
  ) {
    return false;
  }

  try {
    const message =
      createAppAuthProofMessage(
        proof
      );

    return crypto.verify(
      null,

      Buffer.from(
        message,
        'utf8'
      ),

      registeredApp.app_public_key,

      Buffer.from(
        signature,
        'base64'
      )
    );
  } catch (error) {
    console.error(
      'Application proof verification error:',
      error
    );

    return false;
  }
}

// ==================================================
// DESKTOP PROOF HELPERS
// ==================================================

function getDesktopAuthProof(
  proofId: string
):
  | DesktopAuthProofRow
  | undefined {
  return db
    .prepare(`
      SELECT
        proof_id,
        challenge,
        credential_id,
        computer_device_id,
        computer_public_key,
        app_id,
        app_name,
        origin,
        created_at,
        expires_at,
        status,
        used_at
      FROM desktop_auth_proofs
      WHERE proof_id = ?
    `)
    .get(
      proofId
    ) as
    | DesktopAuthProofRow
    | undefined;
}

function expireDesktopProofIfNeeded(
  proof: DesktopAuthProofRow
): DesktopAuthProofRow {
  if (
    proof.status ===
      'pending' &&
    Date.now() >
      proof.expires_at
  ) {
    db.prepare(`
      UPDATE desktop_auth_proofs
      SET status = 'expired'
      WHERE proof_id = ?
        AND status = 'pending'
    `).run(
      proof.proof_id
    );

    return {
      ...proof,
      status: 'expired',
    };
  }

  return proof;
}

function createDesktopAuthProofMessage(
  proof: DesktopAuthProofRow
): string {
  if (proof.origin) {
    return JSON.stringify({
      type:
        'keyless-desktop-auth-proof-v1',

      proofId:
        proof.proof_id,

      challenge:
        proof.challenge,

      computerDeviceId:
        proof.computer_device_id,

      computerPublicKey:
        proof.computer_public_key,

      appId:
        proof.app_id,

      appName:
        proof.app_name,

      origin:
        proof.origin,
    });
  }

  /*
   * Preserve the existing native-app desktop proof
   * message when there is no web origin.
   */
  return JSON.stringify({
    type:
      'keyless-desktop-auth-proof-v1',

    proofId:
      proof.proof_id,

    challenge:
      proof.challenge,

    computerDeviceId:
      proof.computer_device_id,

    computerPublicKey:
      proof.computer_public_key,

    appId:
      proof.app_id,

    appName:
      proof.app_name,
  });
}

function verifyDesktopProofSignature(
  proof: DesktopAuthProofRow,
  trustedComputer: TrustedComputerRow,
  signature: string
): boolean {
  try {
    const message =
      createDesktopAuthProofMessage(
        proof
      );

    return crypto.verify(
      null,

      Buffer.from(
        message,
        'utf8'
      ),

      trustedComputer.computer_public_key,

      Buffer.from(
        signature,
        'base64'
      )
    );
  } catch (error) {
    console.error(
      'Desktop proof verification error:',
      error
    );

    return false;
  }
}

// ==================================================
// PHONE SIGNATURE HELPER
// ==================================================

function verifyPhoneSignature(
  message: string,
  signature: string,
  publicKey: string
): boolean {
  try {
    const signatureBytes =
      Buffer.from(
        signature,
        'base64'
      );

    const publicKeyBytes =
      Buffer.from(
        publicKey,
        'base64'
      );

    if (
      signatureBytes.length !==
        nacl.sign.signatureLength ||
      publicKeyBytes.length !==
        nacl.sign.publicKeyLength
    ) {
      return false;
    }

    return nacl.sign.detached.verify(
      Buffer.from(
        message,
        'utf8'
      ),

      signatureBytes,

      publicKeyBytes
    );
  } catch (error) {
    console.error(
      'Phone signature verification error:',
      error
    );

    return false;
  }
}

// ==================================================
// HEALTH
// ==================================================

app.get(
  '/health',
  (_req, res) => {
    res.json({
      status: 'ok',
      service: 'Keyless',
      database: 'connected',
    });
  }
);

// ==================================================
// REGISTER PHONE CREDENTIAL
// ==================================================

app.post(
  '/credentials/register',
  (req, res) => {
    const {
      credentialId,
      publicKey,
      deviceName,
    } = req.body;

    if (
      typeof credentialId !==
        'string' ||
      typeof publicKey !==
        'string' ||
      typeof deviceName !==
        'string' ||
      !credentialId ||
      !publicKey ||
      !deviceName
    ) {
      return res
        .status(400)
        .json({
          error:
            'credentialId, publicKey and deviceName are required',
        });
    }

    const existing =
      db.prepare(`
        SELECT
          credential_id,
          public_key,
          device_name,
          created_at
        FROM credentials
        WHERE credential_id = ?
      `).get(
        credentialId
      ) as
        | CredentialRow
        | undefined;

    if (
      existing &&
      existing.public_key !==
        publicKey
    ) {
      return res
        .status(409)
        .json({
          error:
            'Credential ID is already registered with a different public key',
        });
    }

    if (existing) {
      db.prepare(`
        UPDATE credentials
        SET device_name = ?
        WHERE credential_id = ?
      `).run(
        deviceName,
        credentialId
      );
    } else {
      db.prepare(`
        INSERT INTO credentials (
          credential_id,
          public_key,
          device_name,
          created_at
        )
        VALUES (?, ?, ?, ?)
      `).run(
        credentialId,
        publicKey,
        deviceName,
        Date.now()
      );
    }

    console.log('');
    console.log(
      `Credential registered: ${credentialId}`
    );

    return res.json({
      status:
        'registered',

      credentialId,
    });
  }
);

// ==================================================
// START COMPUTER PAIRING
// ==================================================

app.post(
  '/pairing/start',
  (req, res) => {
    const {
      computerDeviceId,
      computerName,
      computerPublicKey,
    } = req.body;

    if (
      typeof computerDeviceId !==
        'string' ||
      typeof computerName !==
        'string' ||
      typeof computerPublicKey !==
        'string' ||
      !computerDeviceId ||
      !computerName ||
      !computerPublicKey
    ) {
      return res
        .status(400)
        .json({
          error:
            'computerDeviceId, computerName and computerPublicKey are required',
        });
    }

    const pairingId =
      crypto.randomUUID();

    const challenge =
      crypto
        .randomBytes(32)
        .toString(
          'base64url'
        );

    const createdAt =
      Date.now();

    const expiresAt =
      createdAt +
      PAIRING_TTL_MS;

    db.prepare(`
      INSERT INTO pairing_sessions (
        pairing_id,
        challenge,
        computer_device_id,
        computer_name,
        computer_public_key,
        created_at,
        expires_at,
        status,
        credential_id
      )
      VALUES (
        ?, ?, ?, ?, ?, ?, ?,
        'pending',
        NULL
      )
    `).run(
      pairingId,
      challenge,
      computerDeviceId,
      computerName,
      computerPublicKey,
      createdAt,
      expiresAt
    );

    console.log('');
    console.log(
      'Pairing started'
    );

    console.log(
      `Computer: ${computerName}`
    );

    console.log(
      `Device ID: ${computerDeviceId}`
    );

    console.log(
      `Pairing ID: ${pairingId}`
    );

    console.log('');

    return res.json({
      pairingId,
      challenge,

      computerDeviceId,
      computerName,
      computerPublicKey,

      createdAt,
      expiresAt,

      status:
        'pending',
    });
  }
);

// ==================================================
// GET PAIRING SESSION
// ==================================================

app.get(
  '/pairing/:pairingId',
  (req, res) => {
    const pairingId =
      req.params.pairingId;

    let session =
      getPairingSession(
        pairingId
      );

    if (!session) {
      return res
        .status(404)
        .json({
          error:
            'Pairing session not found',
        });
    }

    session =
      expirePairingIfNeeded(
        session
      );

    return res.json(
      toPairingSession(
        session
      )
    );
  }
);

// ==================================================
// APPROVE PAIRING FROM PHONE
// ==================================================

app.post(
  '/pairing/:pairingId/approve',
  (req, res) => {
    const pairingId =
      req.params.pairingId;

    const {
      credentialId,
      signature,
    } = req.body;

    if (
      typeof credentialId !==
        'string' ||
      typeof signature !==
        'string' ||
      !credentialId ||
      !signature
    ) {
      return res
        .status(400)
        .json({
          error:
            'credentialId and signature are required',
        });
    }

    let session =
      getPairingSession(
        pairingId
      );

    if (!session) {
      return res
        .status(404)
        .json({
          error:
            'Pairing session not found',
        });
    }

    session =
      expirePairingIfNeeded(
        session
      );

    if (
      session.status ===
      'expired'
    ) {
      return res
        .status(410)
        .json({
          error:
            'Pairing session expired',
        });
    }

    if (
      session.status !==
      'pending'
    ) {
      return res
        .status(409)
        .json({
          error:
            `Pairing session is already ${session.status}`,
        });
    }

    const credential =
      db.prepare(`
        SELECT
          credential_id,
          public_key,
          device_name,
          created_at
        FROM credentials
        WHERE credential_id = ?
      `).get(
        credentialId
      ) as
        | CredentialRow
        | undefined;

    if (!credential) {
      return res
        .status(404)
        .json({
          error:
            'Credential not registered',
        });
    }

    const message =
      createPairingMessage(
        session
      );

    const signatureValid =
      verifyPhoneSignature(
        message,
        signature,
        credential.public_key
      );

    if (!signatureValid) {
      return res
        .status(401)
        .json({
          error:
            'Invalid pairing signature',
        });
    }

    const transaction =
      db.transaction(() => {
        const result =
          db.prepare(`
            UPDATE pairing_sessions
            SET
              status = 'approved',
              credential_id = ?
            WHERE pairing_id = ?
              AND status = 'pending'
          `).run(
            credentialId,
            pairingId
          );

        if (
          result.changes !==
          1
        ) {
          throw new Error(
            'Pairing session could not be approved'
          );
        }

        db.prepare(`
          INSERT INTO trusted_computers (
            credential_id,
            computer_device_id,
            computer_name,
            computer_public_key,
            paired_at,
            revoked_at
          )
          VALUES (
            ?, ?, ?, ?, ?, NULL
          )
          ON CONFLICT (
            credential_id,
            computer_device_id
          )
          DO UPDATE SET
            computer_name =
              excluded.computer_name,
            computer_public_key =
              excluded.computer_public_key,
            paired_at =
              excluded.paired_at,
            revoked_at =
              NULL
        `).run(
          credentialId,
          session.computer_device_id,
          session.computer_name,
          session.computer_public_key,
          Date.now()
        );
      });

    try {
      transaction();
    } catch (error) {
      console.error(
        'Database pairing approval failed:',
        error
      );

      return res
        .status(500)
        .json({
          error:
            'Could not save approved pairing',
        });
    }

    console.log('');
    console.log(
      '✓ Context-bound pairing approved'
    );

    console.log(
      `Computer: ${session.computer_name}`
    );

    console.log(
      `Computer Device ID: ${session.computer_device_id}`
    );

    console.log(
      `Phone Credential: ${credentialId}`
    );

    console.log('');

    return res.json({
      status:
        'approved',

      pairingId,

      computerDeviceId:
        session.computer_device_id,

      computerName:
        session.computer_name,

      credentialId,
    });
  }
);

// ==================================================
// LIST ACTIVE TRUSTED COMPUTERS FOR PHONE
// ==================================================

app.get(
  '/trusted-computers/:credentialId',
  (req, res) => {
    const credentialId =
      req.params.credentialId;

    const credential =
      db.prepare(`
        SELECT
          credential_id,
          public_key,
          device_name,
          created_at
        FROM credentials
        WHERE credential_id = ?
      `).get(
        credentialId
      ) as
        | CredentialRow
        | undefined;

    if (!credential) {
      return res
        .status(404)
        .json({
          error:
            'Credential not registered',
        });
    }

    const trustedComputers =
      db.prepare(`
        SELECT
          credential_id,
          computer_device_id,
          computer_name,
          computer_public_key,
          paired_at,
          revoked_at
        FROM trusted_computers
        WHERE credential_id = ?
          AND revoked_at IS NULL
        ORDER BY paired_at DESC
      `).all(
        credentialId
      ) as TrustedComputerRow[];

    return res.json(
      trustedComputers.map(
        (computer) => ({
          credentialId:
            computer.credential_id,

          computerDeviceId:
            computer.computer_device_id,

          computerName:
            computer.computer_name,

          computerPublicKey:
            computer.computer_public_key,

          pairedAt:
            computer.paired_at,

          revokedAt:
            computer.revoked_at,
        })
      )
    );
  }
);

// ==================================================
// REVOKE TRUSTED COMPUTER FROM PHONE
// ==================================================

app.post(
  '/trusted-computers/:computerDeviceId/revoke',
  (req, res) => {
    const computerDeviceId =
      req.params.computerDeviceId;

    const {
      credentialId,
      pairedAt,
      signature,
    } = req.body;

    if (
      typeof credentialId !==
        'string' ||
      typeof pairedAt !==
        'number' ||
      !Number.isFinite(
        pairedAt
      ) ||
      typeof signature !==
        'string' ||
      !credentialId ||
      !computerDeviceId ||
      !signature
    ) {
      return res
        .status(400)
        .json({
          error:
            'credentialId, pairedAt and signature are required',
        });
    }

    const credential =
      db.prepare(`
        SELECT
          credential_id,
          public_key,
          device_name,
          created_at
        FROM credentials
        WHERE credential_id = ?
      `).get(
        credentialId
      ) as
        | CredentialRow
        | undefined;

    if (!credential) {
      return res
        .status(404)
        .json({
          error:
            'Credential not registered',
        });
    }

    const trustedComputer =
      db.prepare(`
        SELECT
          credential_id,
          computer_device_id,
          computer_name,
          computer_public_key,
          paired_at,
          revoked_at
        FROM trusted_computers
        WHERE credential_id = ?
          AND computer_device_id = ?
          AND revoked_at IS NULL
      `).get(
        credentialId,
        computerDeviceId
      ) as
        | TrustedComputerRow
        | undefined;

    if (!trustedComputer) {
      return res
        .status(404)
        .json({
          error:
            'Active trusted computer not found',
        });
    }

    /*
     * pairedAt acts as the trust-version binding.
     *
     * If this same computer is revoked and later
     * paired again, the new pairing receives a new
     * pairedAt value.
     *
     * That means an old signed revocation cannot be
     * replayed against the newly paired relationship.
     */
    if (
      trustedComputer.paired_at !==
      pairedAt
    ) {
      return res
        .status(409)
        .json({
          error:
            'Trusted computer revocation context is stale',
        });
    }

    /*
     * The revocation message is signed by the phone
     * credential. The server stores only the phone's
     * public key, which is enough to verify the action
     * but not enough to create it.
     */
    const revocationMessage =
      createComputerRevocationMessage(
        trustedComputer
      );

    const signatureValid =
      verifyPhoneSignature(
        revocationMessage,
        signature,
        credential.public_key
      );

    if (!signatureValid) {
      return res
        .status(401)
        .json({
          error:
            'Invalid computer revocation signature',
        });
    }

    const revokedAt =
      Date.now();

    const transaction =
      db.transaction(() => {
        const revokeResult =
          db.prepare(`
            UPDATE trusted_computers
            SET revoked_at = ?
            WHERE credential_id = ?
              AND computer_device_id = ?
              AND paired_at = ?
              AND revoked_at IS NULL
          `).run(
            revokedAt,
            credentialId,
            computerDeviceId,
            pairedAt
          );

        if (
          revokeResult.changes !==
          1
        ) {
          throw new Error(
            'Trusted computer could not be revoked'
          );
        }

        /*
         * Any unfinished application proof bound to
         * the revoked computer is closed immediately.
         */
        db.prepare(`
          UPDATE app_auth_proofs
          SET status = 'expired'
          WHERE credential_id = ?
            AND computer_device_id = ?
            AND status = 'pending'
        `).run(
          credentialId,
          computerDeviceId
        );

        /*
         * Any unfinished desktop proof belonging to
         * the revoked relationship is also closed.
         */
        db.prepare(`
          UPDATE desktop_auth_proofs
          SET status = 'expired'
          WHERE credential_id = ?
            AND computer_device_id = ?
            AND status = 'pending'
        `).run(
          credentialId,
          computerDeviceId
        );

        /*
         * Any authentication request already waiting
         * for phone approval is also closed.
         *
         * Completed approvals are not modified.
         */
        db.prepare(`
          UPDATE auth_sessions
          SET status = 'expired'
          WHERE credential_id = ?
            AND computer_device_id = ?
            AND status = 'pending'
        `).run(
          credentialId,
          computerDeviceId
        );
      });

    try {
      transaction();
    } catch (error) {
      console.error(
        'Computer revocation transaction failed:',
        error
      );

      return res
        .status(409)
        .json({
          error:
            'Trusted computer could not be revoked',
        });
    }

    console.log('');
    console.log(
      '✗ Trusted computer cryptographically revoked'
    );

    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    console.log(
      `Computer Device ID: ${trustedComputer.computer_device_id}`
    );

    console.log(
      `Phone Credential: ${credentialId}`
    );

    console.log(
      `Revoked At: ${revokedAt}`
    );

    console.log('');

    return res.json({
      status:
        'revoked',

      credentialId,

      computerDeviceId:
        trustedComputer.computer_device_id,

      computerName:
        trustedComputer.computer_name,

      pairedAt:
        trustedComputer.paired_at,

      revokedAt,
    });
  }
);

// ==================================================
// CREATE ONE-TIME APPLICATION AUTH CHALLENGE
// ==================================================

/*
 * Requesting an application challenge does not prove
 * application ownership. It only creates a short-lived
 * challenge that must be signed by the registered
 * application's private key before a desktop proof can
 * be created.
 */

app.post(
  '/auth/app-proof/start',
  (req, res) => {
    const {
      computerDeviceId,
      computerPublicKey,
      appId,
      origin,
    } = req.body;

    if (
      typeof computerDeviceId !==
        'string' ||
      typeof computerPublicKey !==
        'string' ||
      typeof appId !==
        'string' ||
      !computerDeviceId ||
      !computerPublicKey ||
      !appId
    ) {
      return res
        .status(400)
        .json({
          error:
            'computerDeviceId, computerPublicKey and appId are required',
        });
    }

    const trusted =
      db.prepare(`
        SELECT
          credential_id,
          computer_device_id,
          computer_name,
          computer_public_key,
          paired_at,
          revoked_at
        FROM trusted_computers
        WHERE computer_device_id = ?
          AND computer_public_key = ?
          AND revoked_at IS NULL
      `).all(
        computerDeviceId,
        computerPublicKey
      ) as TrustedComputerRow[];

    if (
      trusted.length ===
      0
    ) {
      return res
        .status(403)
        .json({
          error:
            'This computer is not trusted by Keyless',
        });
    }

    if (
      trusted.length >
      1
    ) {
      return res
        .status(409)
        .json({
          error:
            'Multiple Keyless identities trust this computer',
        });
    }

    const trustedComputer =
      trusted[0];

    const registeredApp =
      getRegisteredApp(
        appId
      );

    if (!registeredApp) {
      return res
        .status(403)
        .json({
          error:
            'Application is not registered with Keyless',
        });
    }

    if (
      !registeredApp.app_public_key
    ) {
      return res
        .status(409)
        .json({
          error:
            'Application does not have a cryptographic identity registered with Keyless',
        });
    }

    let authoritativeOrigin:
      | string
      | null =
        null;

    if (
      registeredApp.app_type ===
      'web'
    ) {
      if (
        typeof origin !==
          'string' ||
        !origin
      ) {
        return res
          .status(400)
          .json({
            error:
              'origin is required for web applications',
          });
      }

      /*
       * Web origins are exact allow-list entries.
       *
       * Example:
       * http://localhost:4000
       *
       * A different scheme, hostname or port is a
       * different origin and must be registered
       * separately.
       */
      const registeredOrigin =
        db.prepare(`
          SELECT
            app_id,
            origin,
            created_at
          FROM registered_app_origins
          WHERE app_id = ?
            AND origin = ?
        `).get(
          registeredApp.app_id,
          origin
        ) as
          | {
              app_id:
                string;

              origin:
                string;

              created_at:
                number;
            }
          | undefined;

      if (!registeredOrigin) {
        return res
          .status(403)
          .json({
            error:
              'Origin is not registered for this Keyless application',
          });
      }

      authoritativeOrigin =
        registeredOrigin.origin;
    }

    db.prepare(`
      UPDATE app_auth_proofs
      SET status = 'expired'
      WHERE status = 'pending'
        AND expires_at < ?
    `).run(
      Date.now()
    );

    const appProofId =
      crypto.randomUUID();

    const challenge =
      crypto
        .randomBytes(32)
        .toString(
          'base64url'
        );

    const createdAt =
      Date.now();

    const expiresAt =
      createdAt +
      APP_PROOF_TTL_MS;

    db.prepare(`
      INSERT INTO app_auth_proofs (
        app_proof_id,
        challenge,
        credential_id,
        computer_device_id,
        computer_public_key,
        app_id,
        origin,
        created_at,
        expires_at,
        status,
        used_at
      )
      VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?,
        'pending',
        NULL
      )
    `).run(
      appProofId,
      challenge,
      trustedComputer.credential_id,
      trustedComputer.computer_device_id,
      trustedComputer.computer_public_key,
      registeredApp.app_id,
      authoritativeOrigin,
      createdAt,
      expiresAt
    );

    console.log('');
    console.log(
      'Application proof challenge created'
    );
    console.log(
      `App: ${registeredApp.app_name}`
    );
    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    if (authoritativeOrigin) {
      console.log(
        `Origin: ${authoritativeOrigin}`
      );
    }

    console.log(
      `App Proof ID: ${appProofId}`
    );
    console.log('');

    return res.json({
      appProofId,
      challenge,

      appId:
        registeredApp.app_id,

      appName:
        registeredApp.app_name,

      origin:
        authoritativeOrigin,

      computerDeviceId:
        trustedComputer.computer_device_id,

      computerName:
        trustedComputer.computer_name,

      computerPublicKey:
        trustedComputer.computer_public_key,

      createdAt,
      expiresAt,

      status:
        'pending',
    });
  }
);

// ==================================================
// CREATE DESKTOP AUTH CHALLENGE USING APP PROOF
// ==================================================

/*
 * A registered application must now prove possession
 * of its private key before Keyless creates a desktop
 * authentication proof.
 *
 * The caller cannot choose appId or appName here.
 * Both are recovered from the one-time app proof and
 * the server-side application registry.
 */

app.post(
  '/auth/proof/start',
  (req, res) => {
    const {
      appProofId,
      appSignature,
    } = req.body;

    if (
      typeof appProofId !==
        'string' ||
      typeof appSignature !==
        'string' ||
      !appProofId ||
      !appSignature
    ) {
      return res
        .status(400)
        .json({
          error:
            'appProofId and appSignature are required',
        });
    }

    let appProof =
      getAppAuthProof(
        appProofId
      );

    if (!appProof) {
      return res
        .status(404)
        .json({
          error:
            'Application authentication proof not found',
        });
    }

    appProof =
      expireAppProofIfNeeded(
        appProof
      );

    if (
      appProof.status ===
      'expired'
    ) {
      return res
        .status(410)
        .json({
          error:
            'Application authentication proof expired',
        });
    }

    if (
      appProof.status !==
      'pending'
    ) {
      return res
        .status(409)
        .json({
          error:
            'Application authentication proof has already been used',
        });
    }

    const registeredApp =
      getRegisteredApp(
        appProof.app_id
      );

    if (!registeredApp) {
      return res
        .status(403)
        .json({
          error:
            'Application is no longer registered with Keyless',
        });
    }

    if (
      !registeredApp.app_public_key
    ) {
      return res
        .status(409)
        .json({
          error:
            'Application cryptographic identity is unavailable',
        });
    }

    const trustedComputer =
      db.prepare(`
        SELECT
          credential_id,
          computer_device_id,
          computer_name,
          computer_public_key,
          paired_at,
          revoked_at
        FROM trusted_computers
        WHERE credential_id = ?
          AND computer_device_id = ?
          AND computer_public_key = ?
          AND revoked_at IS NULL
      `).get(
        appProof.credential_id,
        appProof.computer_device_id,
        appProof.computer_public_key
      ) as
        | TrustedComputerRow
        | undefined;

    if (!trustedComputer) {
      return res
        .status(403)
        .json({
          error:
            'Computer is no longer trusted',
        });
    }

    const appSignatureValid =
      verifyAppProofSignature(
        appProof,
        registeredApp,
        appSignature
      );

    if (!appSignatureValid) {
      return res
        .status(401)
        .json({
          error:
            'Application private-key proof is invalid',
        });
    }

    db.prepare(`
      UPDATE desktop_auth_proofs
      SET status = 'expired'
      WHERE status = 'pending'
        AND expires_at < ?
    `).run(
      Date.now()
    );

    const proofId =
      crypto.randomUUID();

    const challenge =
      crypto
        .randomBytes(32)
        .toString(
          'base64url'
        );

    const createdAt =
      Date.now();

    const expiresAt =
      createdAt +
      DESKTOP_PROOF_TTL_MS;

    const transaction =
      db.transaction(() => {
        const appProofResult =
          db.prepare(`
            UPDATE app_auth_proofs
            SET
              status = 'used',
              used_at = ?
            WHERE app_proof_id = ?
              AND status = 'pending'
          `).run(
            createdAt,
            appProofId
          );

        if (
          appProofResult.changes !==
          1
        ) {
          throw new Error(
            'Application proof was already consumed'
          );
        }

        db.prepare(`
          INSERT INTO desktop_auth_proofs (
            proof_id,
            challenge,
            credential_id,
            computer_device_id,
            computer_public_key,
            app_id,
            app_name,
            origin,
            created_at,
            expires_at,
            status,
            used_at
          )
          VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
            'pending',
            NULL
          )
        `).run(
          proofId,
          challenge,
          appProof.credential_id,
          appProof.computer_device_id,
          appProof.computer_public_key,
          registeredApp.app_id,
          registeredApp.app_name,
          appProof.origin,
          createdAt,
          expiresAt
        );
      });

    try {
      transaction();
    } catch (error) {
      console.error(
        'Could not consume application proof:',
        error
      );

      return res
        .status(409)
        .json({
          error:
            'Application proof could not be consumed',
        });
    }

    console.log('');
    console.log(
      '✓ Application private-key possession verified'
    );
    console.log(
      `App: ${registeredApp.app_name}`
    );
    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    if (appProof.origin) {
      console.log(
        `Origin: ${appProof.origin}`
      );
    }

    console.log(
      `App Proof ID: ${appProof.app_proof_id}`
    );
    console.log(
      `Desktop Proof ID: ${proofId}`
    );
    console.log('');

    return res.json({
      proofId,
      challenge,

      computerDeviceId:
        trustedComputer.computer_device_id,

      computerName:
        trustedComputer.computer_name,

      computerPublicKey:
        trustedComputer.computer_public_key,

      appId:
        registeredApp.app_id,

      appName:
        registeredApp.app_name,

      origin:
        appProof.origin,

      createdAt,
      expiresAt,

      status:
        'pending',
    });
  }
);

// ==================================================
// DIAGNOSTIC DESKTOP PROOF VERIFICATION
// ==================================================

app.post(
  '/auth/proof/verify',
  (req, res) => {
    const {
      proofId,
      signature,
    } = req.body;

    if (
      typeof proofId !==
        'string' ||
      typeof signature !==
        'string' ||
      !proofId ||
      !signature
    ) {
      return res
        .status(400)
        .json({
          error:
            'proofId and signature are required',
        });
    }

    let proof =
      getDesktopAuthProof(
        proofId
      );

    if (!proof) {
      return res
        .status(404)
        .json({
          error:
            'Desktop authentication proof not found',
        });
    }

    proof =
      expireDesktopProofIfNeeded(
        proof
      );

    if (
      proof.status ===
      'expired'
    ) {
      return res
        .status(410)
        .json({
          error:
            'Desktop authentication proof expired',
        });
    }

    if (
      proof.status !==
      'pending'
    ) {
      return res
        .status(409)
        .json({
          error:
            `Desktop authentication proof is already ${proof.status}`,
        });
    }

    const trustedComputer =
      db.prepare(`
        SELECT
          credential_id,
          computer_device_id,
          computer_name,
          computer_public_key,
          paired_at,
          revoked_at
        FROM trusted_computers
        WHERE credential_id = ?
          AND computer_device_id = ?
          AND computer_public_key = ?
          AND revoked_at IS NULL
      `).get(
        proof.credential_id,
        proof.computer_device_id,
        proof.computer_public_key
      ) as
        | TrustedComputerRow
        | undefined;

    if (!trustedComputer) {
      return res
        .status(403)
        .json({
          error:
            'Computer is no longer trusted',
        });
    }

    const signatureValid =
      verifyDesktopProofSignature(
        proof,
        trustedComputer,
        signature
      );

    if (!signatureValid) {
      return res
        .status(401)
        .json({
          error:
            'Invalid desktop authentication signature',
        });
    }

    const usedAt =
      Date.now();

    const result =
      db.prepare(`
        UPDATE desktop_auth_proofs
        SET
          status = 'used',
          used_at = ?
        WHERE proof_id = ?
          AND status = 'pending'
      `).run(
        usedAt,
        proofId
      );

    if (
      result.changes !==
      1
    ) {
      return res
        .status(409)
        .json({
          error:
            'Desktop authentication proof has already been consumed',
        });
    }

    console.log('');
    console.log(
      '✓ Desktop private-key proof verified'
    );

    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    console.log(
      `Computer Device ID: ${proof.computer_device_id}`
    );

    console.log(
      `App: ${proof.app_name}`
    );

    console.log(
      `Proof ID: ${proof.proof_id}`
    );

    console.log('');

    return res.json({
      status:
        'verified',

      proofId:
        proof.proof_id,

      credentialId:
        proof.credential_id,

      computerDeviceId:
        proof.computer_device_id,

      computerName:
        trustedComputer.computer_name,

      appId:
        proof.app_id,

      appName:
        proof.app_name,

      verifiedAt:
        usedAt,
    });
  }
);

// ==================================================
// START PASSWORDLESS SIGN-IN
// ==================================================

app.post(
  '/auth/start',
  (req, res) => {
    const {
      proofId,
      signature,
    } = req.body;

    if (
      typeof proofId !==
        'string' ||
      typeof signature !==
        'string' ||
      !proofId ||
      !signature
    ) {
      return res
        .status(400)
        .json({
          error:
            'proofId and signature are required',
        });
    }

    let proof =
      getDesktopAuthProof(
        proofId
      );

    if (!proof) {
      return res
        .status(404)
        .json({
          error:
            'Desktop authentication proof not found',
        });
    }

    proof =
      expireDesktopProofIfNeeded(
        proof
      );

    if (
      proof.status ===
      'expired'
    ) {
      return res
        .status(410)
        .json({
          error:
            'Desktop authentication proof expired',
        });
    }

    if (
      proof.status !==
      'pending'
    ) {
      return res
        .status(409)
        .json({
          error:
            'Desktop authentication proof has already been used',
        });
    }

    const trustedComputer =
      db.prepare(`
        SELECT
          credential_id,
          computer_device_id,
          computer_name,
          computer_public_key,
          paired_at,
          revoked_at
        FROM trusted_computers
        WHERE credential_id = ?
          AND computer_device_id = ?
          AND computer_public_key = ?
          AND revoked_at IS NULL
      `).get(
        proof.credential_id,
        proof.computer_device_id,
        proof.computer_public_key
      ) as
        | TrustedComputerRow
        | undefined;

    if (!trustedComputer) {
      return res
        .status(403)
        .json({
          error:
            'Computer is no longer trusted',
        });
    }

    const signatureValid =
      verifyDesktopProofSignature(
        proof,
        trustedComputer,
        signature
      );

    if (!signatureValid) {
      return res
        .status(401)
        .json({
          error:
            'Desktop private-key proof is invalid',
        });
    }

    const authId =
      crypto.randomUUID();

    const authChallenge =
      crypto
        .randomBytes(32)
        .toString(
          'base64url'
        );

    const createdAt =
      Date.now();

    const expiresAt =
      createdAt +
      AUTH_TTL_MS;

    const transaction =
      db.transaction(() => {
        const proofResult =
          db.prepare(`
            UPDATE desktop_auth_proofs
            SET
              status = 'used',
              used_at = ?
            WHERE proof_id = ?
              AND status = 'pending'
          `).run(
            createdAt,
            proofId
          );

        if (
          proofResult.changes !==
          1
        ) {
          throw new Error(
            'Desktop proof was already consumed'
          );
        }

        db.prepare(`
          INSERT INTO auth_sessions (
            auth_id,
            challenge,
            credential_id,
            computer_device_id,
            app_id,
            app_name,
            origin,
            created_at,
            expires_at,
            status,
            approved_at
          )
          VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?,
            'pending',
            NULL
          )
        `).run(
          authId,
          authChallenge,
          proof.credential_id,
          proof.computer_device_id,
          proof.app_id,
          proof.app_name,
          proof.origin,
          createdAt,
          expiresAt
        );
      });

    try {
      transaction();
    } catch (error) {
      console.error(
        'Could not create protected authentication session:',
        error
      );

      return res
        .status(409)
        .json({
          error:
            'Desktop proof could not be consumed',
        });
    }

    console.log('');
    console.log(
      '✓ Desktop private-key possession verified'
    );

    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    console.log(
      `Proof ID: ${proof.proof_id}`
    );

    console.log('');

    console.log(
      'Sign-in request started'
    );

    console.log(
      `App: ${proof.app_name}`
    );

    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    console.log(
      `Computer Device ID: ${proof.computer_device_id}`
    );

    console.log(
      `Phone Credential: ${proof.credential_id}`
    );

    console.log(
      `Auth ID: ${authId}`
    );

    console.log('');

    return res.json({
      authId,

      challenge:
        authChallenge,

      credentialId:
        proof.credential_id,

      computerDeviceId:
        proof.computer_device_id,

      computerName:
        trustedComputer.computer_name,

      computerPublicKey:
        trustedComputer.computer_public_key,

      appId:
        proof.app_id,

      appName:
        proof.app_name,

      origin:
        proof.origin,

      createdAt,
      expiresAt,

      status:
        'pending',

      approvedAt:
        null,
    });
  }
);

// ==================================================
// APPROVE SIGN-IN FROM PHONE
// ==================================================

app.post(
  '/auth/:authId/approve',
  (req, res) => {
    const authId =
      req.params.authId;

    const {
      credentialId,
      signature,
    } = req.body;

    if (
      typeof credentialId !==
        'string' ||
      typeof signature !==
        'string' ||
      !credentialId ||
      !signature
    ) {
      return res
        .status(400)
        .json({
          error:
            'credentialId and signature are required',
        });
    }

    let session =
      getAuthSession(
        authId
      );

    if (!session) {
      return res
        .status(404)
        .json({
          error:
            'Authentication session not found',
        });
    }

    session =
      expireAuthIfNeeded(
        session
      );

    if (
      session.status ===
      'expired'
    ) {
      return res
        .status(410)
        .json({
          error:
            'Authentication session expired',
        });
    }

    if (
      session.status !==
      'pending'
    ) {
      return res
        .status(409)
        .json({
          error:
            `Authentication session is already ${session.status}`,
        });
    }

    if (
      credentialId !==
      session.credential_id
    ) {
      return res
        .status(403)
        .json({
          error:
            'Credential does not match authentication session',
        });
    }

    const credential =
      db.prepare(`
        SELECT
          credential_id,
          public_key,
          device_name,
          created_at
        FROM credentials
        WHERE credential_id = ?
      `).get(
        credentialId
      ) as
        | CredentialRow
        | undefined;

    if (!credential) {
      return res
        .status(404)
        .json({
          error:
            'Credential not registered',
        });
    }

    const trustedComputer =
      db.prepare(`
        SELECT
          credential_id,
          computer_device_id,
          computer_name,
          computer_public_key,
          paired_at,
          revoked_at
        FROM trusted_computers
        WHERE credential_id = ?
          AND computer_device_id = ?
          AND revoked_at IS NULL
      `).get(
        credentialId,
        session.computer_device_id
      ) as
        | TrustedComputerRow
        | undefined;

    if (!trustedComputer) {
      return res
        .status(403)
        .json({
          error:
            'Computer is no longer trusted',
        });
    }

    const authMessage =
      createAuthMessage(
        session,
        trustedComputer.computer_public_key
      );

    const signatureValid =
      verifyPhoneSignature(
        authMessage,
        signature,
        credential.public_key
      );

    if (!signatureValid) {
      return res
        .status(401)
        .json({
          error:
            'Invalid authentication signature',
        });
    }

    const approvedAt =
      Date.now();

    const result =
      db.prepare(`
        UPDATE auth_sessions
        SET
          status = 'approved',
          approved_at = ?,
          approval_signature = ?
        WHERE auth_id = ?
          AND status = 'pending'
      `).run(
        approvedAt,
        signature,
        authId
      );

    if (
      result.changes !==
      1
    ) {
      return res
        .status(409)
        .json({
          error:
            'Authentication session could not be approved',
        });
    }

    console.log('');
    console.log(
      '✓ Context-bound sign-in approved'
    );

    console.log(
      `App: ${session.app_name}`
    );

    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    console.log(
      `Computer Device ID: ${session.computer_device_id}`
    );

    console.log(
      `Phone Credential: ${credentialId}`
    );

    console.log(
      `Auth ID: ${authId}`
    );

    console.log('');

    return res.json({
      status:
        'approved',

      authId,

      credentialId,

      computerDeviceId:
        session.computer_device_id,

      computerName:
        trustedComputer.computer_name,

      appId:
        session.app_id,

      appName:
        session.app_name,

      origin:
        session.origin,

      approvedAt,
    });
  }
);

// ==================================================
// DENY SIGN-IN FROM PHONE
// ==================================================

app.post(
  '/auth/:authId/deny',
  (req, res) => {
    const authId =
      req.params.authId;

    const {
      credentialId,
      signature,
    } = req.body;

    if (
      typeof credentialId !==
        'string' ||
      typeof signature !==
        'string' ||
      !credentialId ||
      !signature
    ) {
      return res
        .status(400)
        .json({
          error:
            'credentialId and signature are required',
        });
    }

    let session =
      getAuthSession(
        authId
      );

    if (!session) {
      return res
        .status(404)
        .json({
          error:
            'Authentication session not found',
        });
    }

    session =
      expireAuthIfNeeded(
        session
      );

    if (
      session.status ===
      'expired'
    ) {
      return res
        .status(410)
        .json({
          error:
            'Authentication session expired',
        });
    }

    if (
      session.status !==
      'pending'
    ) {
      return res
        .status(409)
        .json({
          error:
            `Authentication session is already ${session.status}`,
        });
    }

    if (
      credentialId !==
      session.credential_id
    ) {
      return res
        .status(403)
        .json({
          error:
            'Credential does not match authentication session',
        });
    }

    const credential =
      db.prepare(`
        SELECT
          credential_id,
          public_key,
          device_name,
          created_at
        FROM credentials
        WHERE credential_id = ?
      `).get(
        credentialId
      ) as
        | CredentialRow
        | undefined;

    if (!credential) {
      return res
        .status(404)
        .json({
          error:
            'Credential not registered',
        });
    }

    const trustedComputer =
      db.prepare(`
        SELECT
          credential_id,
          computer_device_id,
          computer_name,
          computer_public_key,
          paired_at,
          revoked_at
        FROM trusted_computers
        WHERE credential_id = ?
          AND computer_device_id = ?
          AND revoked_at IS NULL
      `).get(
        credentialId,
        session.computer_device_id
      ) as
        | TrustedComputerRow
        | undefined;

    if (!trustedComputer) {
      return res
        .status(403)
        .json({
          error:
            'Computer is no longer trusted',
        });
    }

    /*
     * Denial is also cryptographically signed.
     *
     * This prevents someone who only knows
     * database identifiers such as:
     *
     * credentialId
     * authId
     * computerDeviceId
     *
     * from denying requests on behalf of
     * the user's phone.
     */

    const denyMessage =
      createAuthDenyMessage(
        session,
        trustedComputer.computer_public_key
      );

    const signatureValid =
      verifyPhoneSignature(
        denyMessage,
        signature,
        credential.public_key
      );

    if (!signatureValid) {
      return res
        .status(401)
        .json({
          error:
            'Invalid denial signature',
        });
    }

    const result =
      db.prepare(`
        UPDATE auth_sessions
        SET status = 'denied'
        WHERE auth_id = ?
          AND status = 'pending'
      `).run(
        authId
      );

    if (
      result.changes !==
      1
    ) {
      return res
        .status(409)
        .json({
          error:
            'Authentication session could not be denied',
        });
    }

    console.log('');
    console.log(
      '✗ Cryptographically signed sign-in denial'
    );

    console.log(
      `App: ${session.app_name}`
    );

    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    console.log(
      `Computer Device ID: ${session.computer_device_id}`
    );

    console.log(
      `Phone Credential: ${credentialId}`
    );

    console.log(
      `Auth ID: ${authId}`
    );

    console.log('');

    return res.json({
      status:
        'denied',

      authId,

      credentialId,

      computerDeviceId:
        session.computer_device_id,

      computerName:
        trustedComputer.computer_name,

      appId:
        session.app_id,

      appName:
        session.app_name,

      origin:
        session.origin,
    });
  }
);

// ==================================================
// GET PENDING REQUESTS FOR PHONE
// ==================================================

app.get(
  '/auth/pending/:credentialId',
  (req, res) => {
    const credentialId =
      req.params.credentialId;

    const sessions =
      db.prepare(`
        SELECT
          auth_id,
          challenge,
          credential_id,
          computer_device_id,
          app_id,
          app_name,
          origin,
          created_at,
          expires_at,
          status,
          approved_at
        FROM auth_sessions
        WHERE credential_id = ?
          AND status = 'pending'
        ORDER BY created_at DESC
      `).all(
        credentialId
      ) as AuthSessionRow[];

    const results =
      sessions.map(
        (session) => {
          const updated =
            expireAuthIfNeeded(
              session
            );

          const computer =
            db.prepare(`
              SELECT
                computer_name,
                computer_public_key
              FROM trusted_computers
              WHERE credential_id = ?
                AND computer_device_id = ?
                AND revoked_at IS NULL
            `).get(
              updated.credential_id,
              updated.computer_device_id
            ) as
              | {
                  computer_name:
                    string;

                  computer_public_key:
                    string;
                }
              | undefined;

          return {
            authId:
              updated.auth_id,

            challenge:
              updated.challenge,

            credentialId:
              updated.credential_id,

            computerDeviceId:
              updated.computer_device_id,

            computerName:
              computer?.computer_name ??
              'Unknown computer',

            computerPublicKey:
              computer?.computer_public_key ??
              null,

            appId:
              updated.app_id,

            appName:
              updated.app_name,

            origin:
              updated.origin,

            createdAt:
              updated.created_at,

            expiresAt:
              updated.expires_at,

            status:
              updated.status,

            approvedAt:
              updated.approved_at,
          };
        }
      );

    return res.json(
      results.filter(
        (session) =>
          session.status ===
          'pending'
      )
    );
  }
);

// ==================================================
// GET AUTH STATUS
// ==================================================

app.get(
  '/auth/:authId',
  (req, res) => {
    const authId =
      req.params.authId;

    let session =
      getAuthSession(
        authId
      );

    if (!session) {
      return res
        .status(404)
        .json({
          error:
            'Authentication session not found',
        });
    }

    session =
      expireAuthIfNeeded(
        session
      );

    const computer =
      db.prepare(`
        SELECT
          computer_name,
          computer_public_key
        FROM trusted_computers
        WHERE credential_id = ?
          AND computer_device_id = ?
          AND revoked_at IS NULL
      `).get(
        session.credential_id,
        session.computer_device_id
      ) as
        | {
            computer_name:
              string;

            computer_public_key:
              string;
          }
        | undefined;

    return res.json({
      // Public proof only; relying parties independently verify this signature.
      approvalSignature: session.approval_signature ?? null,
      authId:
        session.auth_id,

      challenge:
        session.challenge,

      credentialId:
        session.credential_id,

      computerDeviceId:
        session.computer_device_id,

      computerName:
        computer?.computer_name ??
        'Unknown computer',

      computerPublicKey:
        computer?.computer_public_key ??
        null,

      appId:
        session.app_id,

      appName:
        session.app_name,

      origin:
        session.origin,

      createdAt:
        session.created_at,

      expiresAt:
        session.expires_at,

      status:
        session.status,

      approvedAt:
        session.approved_at,
    });
  }
);

// ==================================================
// START SERVER
// ==================================================

app.listen(
  PORT,
  () => {
    console.log('');

    console.log(
      'Keyless backend running'
    );

    console.log(
      `http://localhost:${PORT}`
    );

    console.log('');
  }
);