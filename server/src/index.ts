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

type CredentialRow = {
  credential_id: string;
  public_key: string;
  device_name: string;
  created_at: number;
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
  auth_id: string;
  challenge: string;

  credential_id: string;
  computer_device_id: string;

  app_id: string;
  app_name: string;

  created_at: number;
  expires_at: number;

  status: AuthStatus;

  approved_at:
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
    type: 'keyless-pairing-v1',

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
): PairingSessionRow | undefined {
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
): AuthSessionRow | undefined {
  return db
    .prepare(`
      SELECT
        auth_id,
        challenge,
        credential_id,
        computer_device_id,
        app_id,
        app_name,
        created_at,
        expires_at,
        status,
        approved_at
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
  return JSON.stringify({
    type: 'keyless-auth-v1',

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
      status: 'registered',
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

      status: 'pending',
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

    let signatureValid =
      false;

    try {
      const pairingMessage =
        createPairingMessage(
          session
        );

      const messageBytes =
        Buffer.from(
          pairingMessage,
          'utf8'
        );

      const signatureBytes =
        Buffer.from(
          signature,
          'base64'
        );

      const publicKeyBytes =
        Buffer.from(
          credential.public_key,
          'base64'
        );

      if (
        signatureBytes.length !==
          nacl.sign
            .signatureLength ||
        publicKeyBytes.length !==
          nacl.sign
            .publicKeyLength
      ) {
        signatureValid =
          false;
      } else {
        signatureValid =
          nacl.sign.detached.verify(
            messageBytes,
            signatureBytes,
            publicKeyBytes
          );
      }
    } catch (error) {
      console.error(
        'Signature verification error:',
        error
      );

      signatureValid =
        false;
    }

    if (!signatureValid) {
      return res
        .status(401)
        .json({
          error:
            'Invalid pairing signature',
        });
    }

    const approveTransaction =
      db.transaction(() => {
        const updateResult =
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
          updateResult.changes !==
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
      approveTransaction();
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
      status: 'approved',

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
// PASSWORDLESS AUTHENTICATION
// ==================================================

// --------------------------------------------------
// START SIGN-IN REQUEST
// --------------------------------------------------

app.post(
  '/auth/start',
  (req, res) => {
    const {
      computerDeviceId,
      computerPublicKey,
      appId,
      appName,
    } = req.body;

    if (
      typeof computerDeviceId !==
        'string' ||
      typeof computerPublicKey !==
        'string' ||
      typeof appId !==
        'string' ||
      typeof appName !==
        'string' ||
      !computerDeviceId ||
      !computerPublicKey ||
      !appId ||
      !appName
    ) {
      return res
        .status(400)
        .json({
          error:
            'computerDeviceId, computerPublicKey, appId and appName are required',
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
        WHERE computer_device_id = ?
          AND computer_public_key = ?
          AND revoked_at IS NULL
      `).all(
        computerDeviceId,
        computerPublicKey
      ) as TrustedComputerRow[];

    if (
      trustedComputers.length ===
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
      trustedComputers.length >
      1
    ) {
      return res
        .status(409)
        .json({
          error:
            'Multiple Keyless identities trust this computer. Account selection is not implemented yet.',
        });
    }

    const trustedComputer =
      trustedComputers[0];

    const authId =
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
      AUTH_TTL_MS;

    db.prepare(`
      INSERT INTO auth_sessions (
        auth_id,
        challenge,
        credential_id,
        computer_device_id,
        app_id,
        app_name,
        created_at,
        expires_at,
        status,
        approved_at
      )
      VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?,
        'pending',
        NULL
      )
    `).run(
      authId,
      challenge,
      trustedComputer.credential_id,
      computerDeviceId,
      appId,
      appName,
      createdAt,
      expiresAt
    );

    console.log('');
    console.log(
      'Sign-in request started'
    );

    console.log(
      `App: ${appName}`
    );

    console.log(
      `Computer: ${trustedComputer.computer_name}`
    );

    console.log(
      `Computer Device ID: ${computerDeviceId}`
    );

    console.log(
      `Phone Credential: ${trustedComputer.credential_id}`
    );

    console.log(
      `Auth ID: ${authId}`
    );

    console.log('');

    return res.json({
      authId,
      challenge,

      credentialId:
        trustedComputer.credential_id,

      computerDeviceId,

      computerName:
        trustedComputer.computer_name,

      computerPublicKey:
        trustedComputer.computer_public_key,

      appId,
      appName,

      createdAt,
      expiresAt,

      status: 'pending',
    });
  }
);

// --------------------------------------------------
// APPROVE SIGN-IN REQUEST FROM PHONE
// --------------------------------------------------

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

    let signatureValid =
      false;

    try {
      const authMessage =
        createAuthMessage(
          session,
          trustedComputer.computer_public_key
        );

      const messageBytes =
        Buffer.from(
          authMessage,
          'utf8'
        );

      const signatureBytes =
        Buffer.from(
          signature,
          'base64'
        );

      const publicKeyBytes =
        Buffer.from(
          credential.public_key,
          'base64'
        );

      if (
        signatureBytes.length !==
          nacl.sign
            .signatureLength ||
        publicKeyBytes.length !==
          nacl.sign
            .publicKeyLength
      ) {
        signatureValid =
          false;
      } else {
        signatureValid =
          nacl.sign.detached.verify(
            messageBytes,
            signatureBytes,
            publicKeyBytes
          );
      }
    } catch (error) {
      console.error(
        'Authentication signature verification error:',
        error
      );

      signatureValid =
        false;
    }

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

    const updateResult =
      db.prepare(`
        UPDATE auth_sessions
        SET
          status = 'approved',
          approved_at = ?
        WHERE auth_id = ?
          AND status = 'pending'
      `).run(
        approvedAt,
        authId
      );

    if (
      updateResult.changes !==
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
      status: 'approved',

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

      approvedAt,
    });
  }
);

// --------------------------------------------------
// GET PENDING SIGN-IN REQUESTS FOR PHONE
// --------------------------------------------------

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
          const updatedSession =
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
              updatedSession.credential_id,
              updatedSession.computer_device_id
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
              updatedSession.auth_id,

            challenge:
              updatedSession.challenge,

            credentialId:
              updatedSession.credential_id,

            computerDeviceId:
              updatedSession.computer_device_id,

            computerName:
              computer?.computer_name ??
              'Unknown computer',

            computerPublicKey:
              computer?.computer_public_key ??
              null,

            appId:
              updatedSession.app_id,

            appName:
              updatedSession.app_name,

            createdAt:
              updatedSession.created_at,

            expiresAt:
              updatedSession.expires_at,

            status:
              updatedSession.status,

            approvedAt:
              updatedSession.approved_at,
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

// --------------------------------------------------
// GET SIGN-IN REQUEST STATUS
// --------------------------------------------------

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